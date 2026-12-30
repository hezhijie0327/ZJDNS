package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/dnscert"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	circl "github.com/cloudflare/circl/sign/ed25519"
)

// certUDPServer answers plain-DNS certificate queries over UDP and records
// every received datagram's length.
type certUDPServer struct {
	pc     *net.UDPConn
	mu     sync.Mutex
	lens   []int
	answer []dns.RR
	// questionOverride, when set, replaces the question the response
	// echoes — the hostile-server shape for the question-mismatch check.
	questionOverride string
}

// testResolverConfig mints a resolver identity for certificate-based tests.
func testResolverConfig(t *testing.T) *dnscert.ResolverConfig {
	t.Helper()
	rc, err := dnscert.GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	return &rc
}

// certTXTChunks encodes a certificate into TXT character-strings exactly the
// way the server serves it: `\\`-escaped binary (the fork's TXT packer
// interprets backslash escapes per chunk; UnpackTxtString reverses them),
// split at the RFC 1035 §3.3 255-byte chunk limit without breaking a
// `\\` escape pair across chunks.
func certTXTChunks(t *testing.T, cert *dnscryptcrypto.Certificate) []string {
	t.Helper()
	certBytes, err := cert.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	escaped := make([]byte, 0, len(certBytes)*2)
	for _, c := range certBytes {
		if c == '\\' {
			escaped = append(escaped, '\\', '\\')
		} else {
			escaped = append(escaped, c)
		}
	}
	const maxChunk = 255
	var chunks []string
	i := 0
	for i < len(escaped) {
		end := i
		for end < len(escaped) {
			if escaped[end] == '\\' && end+1 < len(escaped) && escaped[end+1] == '\\' {
				if end+2-i > maxChunk {
					break
				}
				end += 2
			} else {
				if end+1-i > maxChunk {
					break
				}
				end++
			}
		}
		chunks = append(chunks, string(escaped[i:end]))
		i = end
	}
	return chunks
}

// TestBuildState_StrictPQ pins §11.9 downgrade protection: pq_dnscrypt=true
// records provisioned PQ knowledge — a classical-only certificate response
// is an error, never a fallback — while the lenient default keeps serving
// classical certificates.
func TestBuildState_StrictPQ(t *testing.T) {
	c := New(nil)
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	pq, err := rc.NewPQCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewPQCert: %v", err)
	}
	const addr = "127.0.0.1:8443"
	const provider = "2.dnscrypt-cert.example.com."

	// Strict + classical-only response → error, no state.
	_, err = c.buildState(addr, provider, []byte{}, &certPair{classical: classical}, true, true)
	if err == nil || !strings.Contains(err.Error(), "no PQ dnscrypt certificate") {
		t.Fatalf("strict mode must reject a classical-only response, got %v", err)
	}

	// Lenient + classical-only → classical state (unchanged behavior).
	st, err := c.buildState(addr, provider, []byte{}, &certPair{classical: classical}, false, true)
	if err != nil {
		t.Fatalf("lenient classical-only: %v", err)
	}
	if st.esVersion != dnscryptcrypto.XChacha20Poly1305 {
		t.Fatalf("lenient classical-only: esVersion = %v, want classical", st.esVersion)
	}

	// Strict + PQ present → PQ state (provisioned knowledge satisfied).
	st, err = c.buildState(addr, provider, []byte{}, &certPair{pq: pq, classical: classical}, true, true)
	if err != nil {
		t.Fatalf("strict with PQ cert: %v", err)
	}
	if st.esVersion != dnscryptcrypto.XWingPQ {
		t.Fatalf("strict with PQ cert: esVersion = %v, want PQ", st.esVersion)
	}
}

// startCertUDPServer answers plain-DNS certificate queries over UDP and
// records every received datagram's length.
func startCertUDPServer(t *testing.T, answer []dns.RR) *certUDPServer {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	s := &certUDPServer{pc: pc, answer: answer}
	go s.serve()
	return s
}

func (s *certUDPServer) addr() string { return s.pc.LocalAddr().String() }

// setAnswer swaps the served TXT answer set under the mutex (pin-switch tests).
func (s *certUDPServer) setAnswer(answer []dns.RR) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

// setQuestionOverride makes the server answer a foreign question (the
// question-mismatch shape).
func (s *certUDPServer) setQuestionOverride(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.questionOverride = name
}

func (s *certUDPServer) receivedLens() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.lens...)
}

func (s *certUDPServer) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.lens = append(s.lens, n)
		answer := s.answer
		s.mu.Unlock()
		if n < 2 {
			continue
		}
		resp := &dns.Msg{}
		resp.RecursionDesired = true
		resp.ID = binary.BigEndian.Uint16(buf[:2])
		// Echo the question (RFC 7766 §7): the client's cert-fetch response
		// check rejects a question-less reply.
		frame := make([]byte, dns.MsgPrefixSize+n)
		copy(frame[dns.MsgPrefixSize:], buf[:n])
		binary.BigEndian.PutUint16(frame, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		req := &dns.Msg{}
		req.Data = frame
		if req.Unpack() == nil {
			resp.Question = req.Question
		}
		s.mu.Lock()
		override := s.questionOverride
		s.mu.Unlock()
		if override != "" {
			resp.Question = []dns.RR{&dns.TXT{Hdr: dns.Header{Name: override, Class: dns.ClassINET}}}
		}
		resp.Answer = answer
		if packErr := resp.Pack(); packErr != nil {
			continue
		}
		// The pool expects a bare datagram; it prepends the fork prefix.
		_, _ = s.pc.WriteTo(resp.Data[2:], from)
	}
}

// TestFetchState_DirectCertQueryPadded pins §11.3: a client retrieving PQ
// certificates over UDP MUST pad the certificate query to the rollover set —
// including on the direct (non-relayed) path — so the target's
// anti-amplification cap never withholds the PQ records.
func TestFetchState_DirectCertQueryPadded(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	pq, err := rc.NewPQCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewPQCert: %v", err)
	}
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, classical)},
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, pq)},
	}
	srv := startCertUDPServer(t, answer)

	c := New(nil)
	server := &config.UpstreamServer{
		Address:    srv.addr(),
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	publicKey, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	state, err := c.fetchState(ctx, srv.addr(), dnsutil.Fqdn(rc.ProviderName), publicKey, server, false, nil, false, true)
	if err != nil {
		t.Fatalf("fetchState: %v", err)
	}
	if state.esVersion != dnscryptcrypto.XChacha20Poly1305 {
		t.Fatalf("lenient default must select classical, got %v", state.esVersion)
	}
	lens := srv.receivedLens()
	if len(lens) == 0 {
		t.Fatal("cert server received no query")
	}
	if lens[0] < config.DefaultDNSCryptRelayCertProbePaddedLen {
		t.Fatalf("direct cert query wire length = %d, want >= %d (§11.3 rollover cover)",
			lens[0], config.DefaultDNSCryptRelayCertProbePaddedLen)
	}
}

// TestCheckNetworkMovedWipesTicket pins §11.7.3: a resumption ticket is bound
// to the network it was obtained on — an interface-address-set change
// discards the ticket and resume secret, checked at most once per
// DefaultDNSCryptNetChangeCheckInterval.
func TestCheckNetworkMovedWipesTicket(t *testing.T) {
	s := &State{}
	addrA := []net.Addr{&net.IPNet{IP: net.IPv4(10, 0, 0, 1), Mask: net.CIDRMask(24, 32)}}
	addrB := []net.Addr{&net.IPNet{IP: net.IPv4(10, 0, 0, 2), Mask: net.CIDRMask(24, 32)}}
	current := addrA
	s.listAddrs = func() ([]net.Addr, error) { return current, nil }

	s.pqTicket = []byte("ticket")
	s.pqResumeSecret = [dnscryptcrypto.SharedKeySize]byte{1, 2, 3}

	const base = int64(1_000_000)
	// First check inside the interval: baseline only — the ticket stays.
	s.checkNetworkMoved(base)
	if s.pqTicket == nil || s.netAddrsSnap == "" {
		t.Fatal("baseline check must record the snapshot and keep the ticket")
	}

	// Inside the interval a changed address set is not observed yet.
	current = addrB
	s.checkNetworkMoved(base + 30)
	if s.pqTicket == nil {
		t.Fatal("interval throttle must skip the recheck (ticket kept)")
	}

	// Past the interval the move wipes ticket and resume secret.
	s.checkNetworkMoved(base + 61)
	if s.pqTicket != nil || s.pqResumeSecret != ([dnscryptcrypto.SharedKeySize]byte{}) {
		t.Fatal("network change must wipe the ticket and resume secret")
	}
	if s.netAddrsSnap == "" {
		t.Fatal("snapshot must be updated after the wipe")
	}

	// No further change past another interval: nothing to wipe.
	s.pqTicket = []byte("ticket2")
	s.checkNetworkMoved(base + 122)
	if s.pqTicket == nil {
		t.Fatal("unchanged network must keep the ticket")
	}
}

// TestCheckNetworkMoved_ListingFailureKeepsTicket verifies a failed address
// listing leaves the resumption state untouched (no wipe on transient errors).
func TestCheckNetworkMoved_ListingFailureKeepsTicket(t *testing.T) {
	s := &State{}
	changed := false
	s.listAddrs = func() ([]net.Addr, error) {
		if changed {
			return nil, context.DeadlineExceeded
		}
		return []net.Addr{&net.IPNet{IP: net.IPv4(10, 0, 0, 9), Mask: net.CIDRMask(24, 32)}}, nil
	}
	s.pqTicket = []byte("ticket")
	s.pqResumeSecret = [dnscryptcrypto.SharedKeySize]byte{9}

	base := int64(2_000_000)
	s.checkNetworkMoved(base)
	changed = true
	s.checkNetworkMoved(base + int64(config.DefaultDNSCryptNetChangeCheckInterval/time.Second) + 1)
	if s.pqTicket == nil {
		t.Fatal("a failed address listing must keep the ticket")
	}
}

// TestPrepareQuery_RefreshEncapsulatesAfterWipe verifies the wiped-ticket
// fallback end-to-end at the crypto layer: without a ticket prepareQuery
// encapsulates a fresh X-Wing ciphertext (§11.7.3 "start over with a query
// that carries a ciphertext").
func TestPrepareQuery_RefreshEncapsulatesAfterWipe(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	pq, err := rc.NewPQCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewPQCert: %v", err)
	}
	s := &State{
		serverAddress: "127.0.0.1:8443",
		esVersion:     dnscryptcrypto.XWingPQ,
		pqPublicKey:   pq.PqPublicKey,
		pqCertContext: pq.PqCertContext,
	}
	s.pqTicket = []byte("ticket")
	s.pqTicketExpiry = time.Now().Add(time.Minute)
	s.pqResumeSecret = [dnscryptcrypto.SharedKeySize]byte{1}

	q := &dnscryptcrypto.EncryptedQuery{ESVersion: dnscryptcrypto.XWingPQ}
	enc, _, _, err := prepareQuery(s, q, []byte("query-payload"))
	if err != nil {
		t.Fatalf("resumed prepareQuery: %v", err)
	}
	if len(q.PQTicket) == 0 {
		t.Fatal("a stored ticket must produce a resumed query")
	}

	// Wipe (the §11.7.3 network-move path) — the next query must carry a
	// fresh ciphertext, not the ticket.
	s.pqTicket = nil
	q2 := &dnscryptcrypto.EncryptedQuery{ESVersion: dnscryptcrypto.XWingPQ}
	enc2, _, _, err := prepareQuery(s, q2, []byte("query-payload"))
	if err != nil {
		t.Fatalf("fresh prepareQuery: %v", err)
	}
	if len(q2.PQTicket) != 0 || len(q2.PQCiphertext) == 0 {
		t.Fatal("after the wipe the query must carry a fresh ciphertext")
	}
	if bytes.Equal(enc, enc2) {
		t.Fatal("fresh encapsulation must differ from the resumed query")
	}
}

// certAnswerFor wraps one certificate into the TXT answer set the cert UDP
// server serves.
func certAnswerFor(t *testing.T, providerName string, cert *dnscryptcrypto.Certificate) []dns.RR {
	t.Helper()
	return []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: providerName, Class: dns.ClassINET}, Txt: certTXTChunks(t, cert)},
	}
}

// TestStatePinSwitchInvalidatesCache pins the CWE-298 fix: a cached state
// built under provider pin A is never served once the caller pins a NEW
// provider key B (rotation after a suspected compromise).  Both the outer
// cache path and the singleflight second lookup (cachedState) treat the
// stale entry as a miss and delete it — the queued re-check can never
// re-serve the old identity — and the fetch re-validates certificates
// against the NEW pin.
func TestStatePinSwitchInvalidatesCache(t *testing.T) {
	rcA := testResolverConfig(t)
	rcB := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	certA, err := rcA.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert (A): %v", err)
	}
	certB, err := rcB.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert (B): %v", err)
	}
	// Both identities share the provider name — only the pin differs, so the
	// cache key (addr|provider) stays identical across the switch.
	provider := dnsutil.Fqdn(rcA.ProviderName)

	pinA, err := dnscryptcrypto.HexDecodeKey(rcA.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey (A): %v", err)
	}
	pinB, err := dnscryptcrypto.HexDecodeKey(rcB.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey (B): %v", err)
	}

	srv := startCertUDPServer(t, certAnswerFor(t, provider, certA))
	c := New(nil)
	addr := srv.addr()
	serverCfg := &config.UpstreamServer{Address: addr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	stA, err := c.state(ctx, addr, provider, pinA, serverCfg, false, nil)
	if err != nil {
		t.Fatalf("state under pin A: %v", err)
	}
	if n := len(srv.receivedLens()); n != 1 {
		t.Fatalf("cert fetches under pin A = %d, want 1", n)
	}
	hit, err := c.state(ctx, addr, provider, pinA, serverCfg, false, nil)
	if err != nil {
		t.Fatalf("cached state under pin A: %v", err)
	}
	if hit != stA {
		t.Fatal("the same pin must be served from cache")
	}

	// Switch the configured pin to B while the server now serves B's cert.
	srv.setAnswer(certAnswerFor(t, provider, certB))
	cacheKey := addr + "|" + provider
	// The singleflight second lookup (cachedState) must not serve the
	// stale entry either: the first pin-mismatch lookup deletes it, and a
	// queued re-check with either pin misses from then on.
	if st, hit, lookupErr := c.cachedState(cacheKey, pinB); lookupErr != nil || hit || st != nil {
		t.Fatalf("pin B lookup must miss the pin A entry (state=%v err=%v)", st, lookupErr)
	}
	if st, hit, lookupErr := c.cachedState(cacheKey, pinA); lookupErr != nil || hit || st != nil {
		t.Fatalf("stale pin A entry must stay deleted after the pin-mismatch miss (state=%v err=%v)", st, lookupErr)
	}

	stB, err := c.state(ctx, addr, provider, pinB, serverCfg, false, nil)
	if err != nil {
		t.Fatalf("state under pin B: %v", err)
	}
	if stB == stA {
		t.Fatal("pin switch must not serve the cached pin A state")
	}
	if !bytes.Equal(stB.serverPK, pinB) {
		t.Fatal("the fresh state must be pinned to the NEW provider key")
	}
	if n := len(srv.receivedLens()); n != 2 {
		t.Fatalf("cert fetches after the pin switch = %d, want 2 (fresh validation required)", n)
	}
}

// TestStatePinSwitchRejectsForeignCert completes the reporter's rotation
// scenario: with the caller pinned to the NEW key B but the server still
// serving certificates under the OLD identity A, the fetch fails outright —
// nothing from the old identity is served or cached.
func TestStatePinSwitchRejectsForeignCert(t *testing.T) {
	rcA := testResolverConfig(t)
	rcB := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	certA, err := rcA.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert (A): %v", err)
	}
	provider := dnsutil.Fqdn(rcA.ProviderName)
	pinB, err := dnscryptcrypto.HexDecodeKey(rcB.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey (B): %v", err)
	}

	srv := startCertUDPServer(t, certAnswerFor(t, provider, certA))
	c := New(nil)
	serverCfg := &config.UpstreamServer{Address: srv.addr()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = c.state(ctx, srv.addr(), provider, pinB, serverCfg, false, nil)
	if err == nil || !strings.Contains(err.Error(), "no valid dnscrypt certificate") {
		t.Fatalf("a certificate not verifying under the active pin must fail the fetch, got %v", err)
	}
}

// TestFetchStateCertQuestionMismatch pins RFC 7766 §7 on the plain-DNS
// cert fetch: the pooled cert exchange routes responses by 2-byte ID only,
// so a response answering a DIFFERENT question must never reach parseCert
// — the client identity built from a foreign answer would ride the
// certificate's whole validity window.
func TestFetchStateCertQuestionMismatch(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	cert, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	// Answer with the certificate under a FOREIGN owner name.
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: dnsutil.Fqdn(rc.ProviderName), Class: dns.ClassINET}, Txt: certTXTChunks(t, cert)},
	}
	srv := startCertUDPServer(t, answer)
	// The hostile server answers a DIFFERENT question than the one asked.
	srv.setQuestionOverride("2.dnscrypt-cert.other.example.")
	c := New(nil)
	server := &config.UpstreamServer{
		Address:    srv.addr(),
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	publicKey, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	_, err = c.fetchState(ctx, srv.addr(), dnsutil.Fqdn(rc.ProviderName), publicKey, server, false, nil, false, true)
	if err == nil || !strings.Contains(err.Error(), "question mismatch") {
		t.Fatalf("a cert answer for a foreign question was accepted: %v", err)
	}
}

// TestBuildStatePublishesEphemeralKeys pins the publish-ordering fix: the
// state buildState stores into the shared cache must already carry the
// configured ephemeral_keys — the write used to happen AFTER the publish
// (an unsynchronized write racing cache-hit readers, and a window where a
// query read the zero value false and used the long-term key despite the
// documented default true).
func TestBuildStatePublishesEphemeralKeys(t *testing.T) {
	c := New(nil)
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	cert, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	const addr = "127.0.0.1:8443"
	provider := dnsutil.Fqdn(rc.ProviderName)

	st, err := c.buildState(addr, provider, []byte{}, &certPair{classical: cert}, false, true)
	if err != nil {
		t.Fatalf("buildState: %v", err)
	}
	if !st.ephemeralKeys {
		t.Fatal("the returned state lost ephemeral_keys=true — a query in the publish window reads the zero value (false) and falls back to the long-term key")
	}
	cached, ok, err := c.cachedState(dnscryptStateCacheKey(addr, provider, false, true), []byte{})
	if err != nil || !ok || cached != st {
		t.Fatalf("cachedState = (%v, %v, %v), want the published state", cached, ok, err)
	}
	if !cached.ephemeralKeys {
		t.Fatal("the cached (published) state lost ephemeral_keys=true")
	}
}

// TestBuildStateExpiryCappedByCertNotAfter pins the cache-lifetime cap: a
// cached state never outlives the certificate it was built from — a
// short-lived certificate cached near its end forces revalidation after
// NotAfter even though the policy TTL is far from expired — and a
// certificate already past NotAfter at selection time fails the fetch.
func TestBuildStateExpiryCappedByCertNotAfter(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	const addr = "127.0.0.1:8443"
	provider := dnsutil.Fqdn(rc.ProviderName)

	// Short-lived certificate: the cap binds — the policy TTL (1h) must not
	// extend the state past NotAfter.
	c1 := New(nil)
	short, err := rc.NewCert(now-60, now+120)
	if err != nil {
		t.Fatalf("NewCert (short): %v", err)
	}
	st, err := c1.buildState(addr, provider, []byte{}, &certPair{classical: short}, false, true)
	if err != nil {
		t.Fatalf("buildState (short): %v", err)
	}
	wantEnd := time.Unix(int64(short.NotAfter)+1, 0)
	if !st.expires.Equal(wantEnd) {
		t.Fatalf("expires = %v, want the certificate deadline %v (policy TTL must not serve past NotAfter)", st.expires, wantEnd)
	}

	// Long-lived certificate: the policy TTL stays the binding limit
	// (unchanged behavior).
	c2 := New(nil)
	long, err := rc.NewCert(now-60, now+6*3600)
	if err != nil {
		t.Fatalf("NewCert (long): %v", err)
	}
	before := time.Now()
	st, err = c2.buildState(addr, provider, []byte{}, &certPair{classical: long}, false, true)
	if err != nil {
		t.Fatalf("buildState (long): %v", err)
	}
	// Not Before: Windows' coarse monotonic clock can return an identical
	// reading for both time.Now calls — equality still proves the
	// certificate did not shorten the policy TTL.
	if st.expires.Before(before.Add(config.DefaultDNSCryptCertificateCacheTTL)) {
		t.Fatalf("expires = %v, want the uncapped policy TTL (at or beyond %v)", st.expires, before.Add(config.DefaultDNSCryptCertificateCacheTTL))
	}

	// Certificate already past NotAfter at selection: fail, never cache.
	c3 := New(nil)
	expired, err := rc.NewCert(now-3600, now-1)
	if err != nil {
		t.Fatalf("NewCert (expired): %v", err)
	}
	_, err = c3.buildState(addr, provider, []byte{}, &certPair{classical: expired}, false, true)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("a certificate past NotAfter must fail buildState, got %v", err)
	}
}

// TestParseCertSkipsUnsupportedConstruction pins draft §5.4.4 serial
// selection "that match a supported protocol version": a certificate whose
// construction the client cannot speak is dropped at unmarshal
// (UnmarshalBinary's ErrESVersion — the only parse path into parseCert)
// and must never win the serial selection.  A selected legacy cert would
// stall every query for the certificate's whole validity window: the
// client encrypts XChacha20Poly1305 under a key the resolver never
// derives, and no decrypt failure ever fires deleteState.
func TestParseCertSkipsUnsupportedConstruction(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix())           //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	valid, err := rc.NewCert(now-30, now+3600) // serial now-30, still date-valid
	if err != nil {
		t.Fatalf("NewCert (valid): %v", err)
	}
	legacy, err := rc.NewCert(now-10, now+7200) // HIGHER serial (now-10), date-valid
	if err != nil {
		t.Fatalf("NewCert (legacy): %v", err)
	}
	legacy.ESVersion = dnscryptcrypto.CryptoConstruction(0x0001) // unsupported construction
	privateKey, err := dnscryptcrypto.HexDecodeKey(rc.PrivateKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	legacy.Sign(circl.PrivateKey(privateKey))

	publicKey, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey (provider): %v", err)
	}
	provider := dnsutil.Fqdn(rc.ProviderName)
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: provider, Class: dns.ClassINET}, Txt: certTXTChunks(t, legacy)},
		&dns.TXT{Hdr: dns.Header{Name: provider, Class: dns.ClassINET}, Txt: certTXTChunks(t, valid)},
	}
	pair, err := parseCert(answer, publicKey, provider)
	if err != nil {
		t.Fatalf("parseCert: %v", err)
	}
	// parseCert returns freshly unmarshalled certificates — compare by value.
	if pair.classical == nil || pair.classical.Serial != valid.Serial || pair.classical.ESVersion != dnscryptcrypto.XChacha20Poly1305 {
		t.Fatalf("classical cert selected is %+v, want the supported-construction cert serial %d (the higher-serial legacy cert must be skipped)", pair.classical, valid.Serial)
	}
	if pair.pq != nil {
		t.Fatal("no PQ cert was offered")
	}
}

// TestResolveStampFailsFastOnShape pins the validation order in
// resolveStamp: a missing address fails before the public-key hex decode
// runs — shape checks precede the work they would waste.
func TestResolveStampFailsFastOnShape(t *testing.T) {
	c := &Client{}
	_, _, _, err := c.resolveStamp(&config.UpstreamServer{
		Address:   "",
		PublicKey: "not-hex-garbage", // decode would fail if this were reached
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "address is empty") {
		t.Fatalf("address shape should fail before key decoding, got: %v", err)
	}
}

// TestStateCacheKeyDistinguishesPQPosture pins the posture dimension of the
// certificate-State cache key (draft-denis-dprive-dnscrypt §11.9): two
// upstreams sharing address and provider name but differing in pq_dnscrypt
// must not share a cached State — the strict-PQ upstream would silently
// receive the classical-certificate entry.
func TestStateCacheKeyDistinguishesPQPosture(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, classical)},
	}
	tr := startFramedTCPTracker(t, answer)

	c := New(nil)
	base := &config.UpstreamServer{
		Address:    tr.addr(),
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	strict := *base
	strictTrue := true
	strict.PQDNSCrypt = &strictTrue

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	publicKey, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	// Prime: the classical-posture upstream fetches and caches its State.
	addr := tr.addr()
	provider := dnsutil.Fqdn(rc.ProviderName)
	if _, err := c.state(ctx, addr, provider, publicKey, base, true, nil); err != nil {
		t.Fatalf("classical posture fetch: %v", err)
	}
	// The strict-PQ upstream on the SAME address must not receive the
	// classical entry: its posture is part of the key, so it refetches —
	// and the stub publishes no PQ certificate, so the strict fetch fails
	// closed (§11.9: never fall back).
	if _, err := c.state(ctx, addr, provider, publicKey, &strict, true, nil); err == nil {
		t.Fatal("the strict-PQ upstream served the cached classical State — the posture is not part of the cache identity (draft-denis-dprive-dnscrypt §11.9)")
	}
}

// TestStateFollowerPinMismatchFails pins the post-Do pin compare: a query
// carrying a rotated pin that joins an in-flight cert fetch under the SAME
// cache key (addr|provider|posture) receives the leader's State — it must
// be rejected, not served with the old identity's certificates (CWE-298).
// The leader here is seeded by an in-flight goroutine whose pin differs.
func TestStateFollowerPinMismatchFails(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, classical)},
	}
	tr := startFramedTCPTracker(t, answer)
	c := New(nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The singleflight key the caller builds from a DIFFERENT pin: same
	// addr/provider/posture, pin bytes swapped.  The closure the leader
	// runs carries the rig's real pin and succeeds; the follower's caller
	// pin must fail the post-Do compare rather than ride the leader's
	// state.  Drive it directly through the group: prime the group with a
	// leader that returns the rig's state, then call state() — which
	// short-circuits on its own cachedState pin check OR joins the flight.
	// The flight shape is what the fix guards; the sequential shape is
	// covered by TestDNSCryptCertPinMismatch.
	addr := tr.addr()
	provider := dnsutil.Fqdn(rc.ProviderName)
	publicKey, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	wrongPin := make([]byte, len(publicKey))
	copy(wrongPin, publicKey)
	wrongPin[0] ^= 0xFF

	// Seed an in-flight leader under the SAME key the mismatched caller
	// will join: the group dedups by cacheKey, which does not include the
	// pin — that is exactly the gap.
	base := &config.UpstreamServer{
		Address:    addr,
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	stateGroupKey := dnscryptStateCacheKey(addr, provider, false, true)
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		_, _, _ = c.stateGroup.Do(ctx, stateGroupKey, func(workCtx context.Context) (*State, error) {
			time.Sleep(50 * time.Millisecond) // hold the flight open
			st := &State{serverAddress: addr, serverPK: publicKey}
			return st, nil
		})
	}()
	time.Sleep(10 * time.Millisecond) // let the leader enter the flight

	rotated := *base
	rotated.PublicKey = dnscryptcrypto.HexEncodeKey(wrongPin)
	wrongKey, err := dnscryptcrypto.HexDecodeKey(rotated.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	_, err = c.state(ctx, addr, provider, wrongKey, &rotated, true, nil)
	<-leaderDone
	if err == nil {
		t.Fatal("a rotated-pin caller joined an in-flight fetch and rode the leader's State — the post-Do pin compare is missing (CWE-298)")
	}
}

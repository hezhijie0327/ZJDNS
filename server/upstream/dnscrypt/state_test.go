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
)

// certUDPServer answers plain-DNS certificate queries over UDP and records
// every received datagram's length.
type certUDPServer struct {
	pc     *net.UDPConn
	mu     sync.Mutex
	lens   []int
	answer []dns.RR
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

// TestBuildState_StrictPQ pins §11.9 downgrade protection: pqdnscrypt=true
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
	_, err = c.buildState(addr, provider, []byte{}, &certPair{classical: classical}, true)
	if err == nil || !strings.Contains(err.Error(), "no PQ dnscrypt certificate") {
		t.Fatalf("strict mode must reject a classical-only response, got %v", err)
	}

	// Lenient + classical-only → classical state (unchanged behavior).
	st, err := c.buildState(addr, provider, []byte{}, &certPair{classical: classical}, false)
	if err != nil {
		t.Fatalf("lenient classical-only: %v", err)
	}
	if st.esVersion != dnscryptcrypto.XChacha20Poly1305 {
		t.Fatalf("lenient classical-only: esVersion = %v, want classical", st.esVersion)
	}

	// Strict + PQ present → PQ state (provisioned knowledge satisfied).
	st, err = c.buildState(addr, provider, []byte{}, &certPair{pq: pq, classical: classical}, true)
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
		s.mu.Unlock()
		if n < 2 {
			continue
		}
		resp := &dns.Msg{}
		resp.RecursionDesired = true
		resp.ID = binary.BigEndian.Uint16(buf[:2])
		resp.Answer = s.answer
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
	state, err := c.fetchState(ctx, srv.addr(), dnsutil.Fqdn(rc.ProviderName), publicKey, server, false, nil)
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

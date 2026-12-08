package dnscrypt

import (
	"bytes"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
)

// ageWindow shifts a key window's Serial/NotBefore/NotAfter back by d,
// simulating a window minted d earlier (Serial tracks mint-time ts_start)
// without invalidating the cert (NotAfter stays ahead).
func ageWindow(srv *Server, idx int, d time.Duration) {
	srv.mu.Lock()
	defer srv.mu.Unlock()
	k := &srv.keys[idx]
	nb := k.pair.Classical.NotBefore - uint32(d/time.Second) //nolint:gosec // G115: test window shift — protocol-bounded uint32
	na := nb + uint32(config.DefaultDNSCryptCertificateTTL/time.Second)
	k.pair.Classical.Serial = nb
	k.pair.Classical.NotBefore = nb
	k.pair.Classical.NotAfter = na
	k.pair.PQ.Serial = nb
	k.pair.PQ.NotBefore = nb
	k.pair.PQ.NotAfter = na
}

// extractCert decodes the TXT chunks of a handshake answer back into the raw
// certificate bytes.  The codeberg.org/miekg/dns fork encodes non-printable
// bytes as \DDD in TXT rdata on pack and does NOT decode them on unpack, so
// the raw wire form is recovered here (\\ stays \\ — the escapeBackslash
// doubling of a literal backslash — and \DDD becomes the byte).
func extractCert(t *testing.T, rr dns.RR) []byte {
	t.Helper()
	txt, ok := rr.(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", rr)
	}
	s := strings.Join(txt.Txt, "")
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		// \\ (escapeBackslash doubling of a literal backslash, passed through
		// verbatim) must be folded before \DDD — matching order matters.
		if i+1 < len(s) && s[i+1] == '\\' {
			out = append(out, '\\')
			i++
			continue
		}
		if i+3 < len(s) && s[i+1] >= '0' && s[i+1] <= '9' &&
			s[i+2] >= '0' && s[i+2] <= '9' && s[i+3] >= '0' && s[i+3] <= '9' {
			out = append(out, (s[i+1]-'0')*100+(s[i+2]-'0')*10+s[i+3]-'0')
			i += 3
		}
	}
	return out
}

func TestKeyRotation(t *testing.T) {
	certificateCfg := testCfg()

	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// After startup: one key pair.
	if len(srv.keys) != 1 {
		t.Fatalf("after New: want 1 key, got %d", len(srv.keys))
	}

	// Serial tracks the window start (§5.5: a higher serial signals rotation).
	if srv.current().Classical.Serial != srv.current().Classical.NotBefore {
		t.Errorf("serial: want %d (ts_start), got %d", srv.current().Classical.NotBefore, srv.current().Classical.Serial)
	}

	// Age the initial window 8h → the next renewal mints a second window
	// from the seed chain.
	ageWindow(srv, 0, 8*time.Hour)
	srv.updateKeys()

	if len(srv.keys) != 2 {
		t.Fatalf("after updateKeys: want 2 keys, got %d", len(srv.keys))
	}

	// Both certs in each pair are non-nil and each pair shares one serial.
	for _, k := range srv.keys {
		if k.pair.Classical == nil || k.pair.PQ == nil {
			t.Error("cert pair has a nil cert")
		}
		if k.pair.Classical.Serial != k.pair.PQ.Serial {
			t.Error("cert pair serials differ")
		}
	}
	// The renewed window (newest first at index 0) carries a higher serial —
	// the §5.5 rotation signal.
	if srv.keys[0].pair.Classical.Serial <= srv.keys[1].pair.Classical.Serial {
		t.Errorf("renewed serial not higher: newest=%d previous=%d",
			srv.keys[0].pair.Classical.Serial, srv.keys[1].pair.Classical.Serial)
	}

	// Classical cert has non-zero ResolverSk.
	if srv.keys[0].pair.Classical.ResolverSk == [dnscryptcrypto.KeySize]byte{} {
		t.Error("current classical cert has zero ResolverSk")
	}

	// PQ cert has non-zero PqPrivateKey.
	if len(srv.keys[0].pair.PQ.PqPrivateKey) == 0 {
		t.Error("current PQ cert has zero-length PqPrivateKey")
	}

	// Seed chain: the newest window's PK derives from the previous SK.
	seed := srv.keys[1].pair.Classical.ResolverSk
	_, wantPk := dnscryptcrypto.X25519KeyPairFromSeed(seed)
	if !bytes.Equal(srv.keys[0].pair.Classical.ResolverPk[:], wantPk[:]) {
		t.Error("seed chain: new window PK does not derive from previous SK")
	}

	// Age the oldest window past NotAfter → the next renewal purges it,
	// leaving only the newest window.
	ageWindow(srv, 1, 24*time.Hour)
	srv.updateKeys()
	if len(srv.keys) != 1 {
		t.Errorf("after purge renewal: want 1 key (expired window dropped), got %d", len(srv.keys))
	}
}

func TestCertPairTXT(t *testing.T) {
	certificateCfg := testCfg()

	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Classical cert: 124 bytes — fits in 1 chunk.
	classicalChunks := buildCertTXTForCert(srv.keys[0].pair.Classical)
	if len(classicalChunks) != 1 {
		t.Errorf("classical cert: want 1 TXT chunk, got %d", len(classicalChunks))
	}

	// PQ cert: 1320 bytes — 6 chunks (1320 / 255 = 5.17 → 6).
	pqChunks := buildCertTXTForCert(srv.keys[0].pair.PQ)
	if len(pqChunks) < 5 {
		t.Errorf("PQ cert: want >= 5 TXT chunks, got %d", len(pqChunks))
	}

	// Verify serial alignment across the pair.
	if srv.keys[0].pair.Classical.Serial != srv.keys[0].pair.PQ.Serial {
		t.Error("classical and PQ serial differ")
	}
	if srv.keys[0].pair.Classical.NotAfter != srv.keys[0].pair.PQ.NotAfter {
		t.Error("classical and PQ NotAfter differ")
	}
}

func TestHandshakeTTL(t *testing.T) {
	certificateCfg := testCfg()

	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Build a valid handshake TXT query.
	m := new(dns.Msg)
	txtRR := new(dns.TXT)
	txtRR.Hdr = dns.Header{Name: "2.dnscrypt-cert.example.com.", Class: dns.ClassINET}
	m.Question = []dns.RR{txtRR}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	query := m.Data

	staticTTL := uint32(config.DefaultDNSCryptCertificateRenewal / time.Second) // 8h

	// Case 1: single fresh window → 2 certs (Classical + PQ), static TTL = 8h
	// (the renewal interval, matching encrypted-dns-server).
	res, err := srv.handleHandshake(query[dns.MsgPrefixSize:], false)
	if err != nil {
		t.Fatalf("handleHandshake: %v", err)
	}

	reply := new(dns.Msg)
	reply.Data = zdnsutil.WithWirePrefix(res) // bare datagram
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	if len(reply.Answer) != 2 {
		t.Fatalf("single window: want 2 answer records, got %d", len(reply.Answer))
	}

	for _, rr := range reply.Answer {
		if rr.Header().TTL != staticTTL {
			t.Errorf("TTL: want %d (static renewal interval), got %d", staticTTL, rr.Header().TTL)
		}
	}

	// Case 2: multiple internal windows (seed chain) — the handshake still
	// returns ONLY the newest window's 2 certs, with the same static TTL.
	ageWindow(srv, 0, 16*time.Hour)
	srv.updateKeys()
	if len(srv.keys) < 2 {
		t.Fatalf("multi-window setup: want >= 2 keys, got %d", len(srv.keys))
	}

	res, err = srv.handleHandshake(query[dns.MsgPrefixSize:], false)
	if err != nil {
		t.Fatalf("handleHandshake multi-window: %v", err)
	}

	reply = new(dns.Msg)
	reply.Data = zdnsutil.WithWirePrefix(res) // bare datagram
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack reply multi-window: %v", err)
	}

	if len(reply.Answer) != 2 {
		t.Fatalf("multi-window: want 2 answer records (newest window only), got %d", len(reply.Answer))
	}
	for _, rr := range reply.Answer {
		if rr.Header().TTL != staticTTL {
			t.Errorf("multi-window TTL: want %d, got %d", staticTTL, rr.Header().TTL)
		}
	}

	// The returned classical cert must be the NEWEST window's cert.
	wantClassical, err := srv.keys[0].pair.Classical.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal newest classical cert: %v", err)
	}
	gotClassical := extractCert(t, reply.Answer[0])
	if !bytes.Equal(gotClassical, wantClassical) {
		t.Error("handshake returned a stale window's classical cert")
	}

	// The returned PQ cert must be the NEWEST window's PQ cert.
	wantPQ, err := srv.keys[0].pair.PQ.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal newest PQ cert: %v", err)
	}
	gotPQ := extractCert(t, reply.Answer[1])
	if !bytes.Equal(gotPQ, wantPQ) {
		t.Error("handshake returned a stale window's PQ cert")
	}
}

func TestHandshakeRefusesNonProvider(t *testing.T) {
	certificateCfg := testCfg()
	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// packQuery builds a single-question DNS query and returns its wire bytes.
	packQuery := func(name string, qtype uint16) []byte {
		m := new(dns.Msg)
		hdr := dns.Header{Name: name, Class: dns.ClassINET}
		switch qtype {
		case dns.TypeTXT:
			m.Question = []dns.RR{&dns.TXT{Hdr: hdr}}
		case dns.TypeA:
			m.Question = []dns.RR{&dns.A{Hdr: hdr}}
		}
		if err := m.Pack(); err != nil {
			t.Fatalf("pack query: %v", err)
		}
		return m.Data[dns.MsgPrefixSize:] // bare datagram for handleHandshake
	}

	// unpackReply decodes a handshake response (a bare datagram).
	unpackReply := func(res []byte) *dns.Msg {
		t.Helper()
		reply := new(dns.Msg)
		reply.Data = zdnsutil.WithWirePrefix(res)
		if err := reply.Unpack(); err != nil {
			t.Fatalf("unpack reply: %v", err)
		}
		return reply
	}

	// TXT for another dnscrypt-cert name → explicit REFUSED, not silence.
	res, err := srv.handleHandshake(packQuery("3.dnscrypt-cert.example.com.", dns.TypeTXT), false)
	if err != nil {
		t.Fatalf("handleHandshake wrong-name: %v", err)
	}
	reply := unpackReply(res)
	if reply.Rcode != dns.RcodeRefused {
		t.Errorf("wrong-name: want Rcode=REFUSED, got %s", dns.RcodeToString[reply.Rcode])
	}
	if !reply.Response {
		t.Error("wrong-name: response is not flagged as a reply (QR=0)")
	}
	if !reply.RecursionAvailable {
		t.Error("wrong-name: REFUSED must set RA (this is a recursive resolver)")
	}
	if reply.Authoritative {
		t.Error("wrong-name: REFUSED must not set AA (not an authoritative answer)")
	}
	if len(reply.Answer) != 0 {
		t.Errorf("wrong-name: want 0 answers, got %d", len(reply.Answer))
	}

	// Non-TXT query for the provider name → REFUSED too.
	res, err = srv.handleHandshake(packQuery("2.dnscrypt-cert.example.com.", dns.TypeA), false)
	if err != nil {
		t.Fatalf("handleHandshake wrong-type: %v", err)
	}
	reply = unpackReply(res)
	if reply.Rcode != dns.RcodeRefused {
		t.Errorf("wrong-type: want Rcode=REFUSED, got %s", dns.RcodeToString[reply.Rcode])
	}

	// The provider's own TXT query still serves the certs.
	res, err = srv.handleHandshake(packQuery("2.dnscrypt-cert.example.com.", dns.TypeTXT), false)
	if err != nil {
		t.Fatalf("handleHandshake provider: %v", err)
	}
	reply = unpackReply(res)
	if reply.Rcode != dns.RcodeSuccess {
		t.Errorf("provider: want Rcode=NOERROR, got %s", dns.RcodeToString[reply.Rcode])
	}
	if len(reply.Answer) != 2 {
		t.Errorf("provider: want 2 cert TXT records, got %d", len(reply.Answer))
	}
}

func TestSeedChain(t *testing.T) {
	certificateCfg := testCfg()
	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 16h of age → 2 missed renewals (8h, 16h) are caught up on the next
	// updateKeys: 2 new windows + the original = 3.
	ageWindow(srv, 0, 16*time.Hour)
	srv.updateKeys()
	if len(srv.keys) != 3 {
		t.Fatalf("16h catch-up: want 3 windows, got %d", len(srv.keys))
	}

	// Chain: each window's PK derives from the previous window's SK, and
	// windows are ordered newest-first (NotBefore strictly decreasing).
	for i := 0; i+1 < len(srv.keys); i++ {
		seed := srv.keys[i+1].pair.Classical.ResolverSk
		_, wantPk := dnscryptcrypto.X25519KeyPairFromSeed(seed)
		if !bytes.Equal(srv.keys[i].pair.Classical.ResolverPk[:], wantPk[:]) {
			t.Errorf("window %d PK not derived from window %d SK (chain broken)", i, i+1)
		}
		if srv.keys[i].pair.Classical.NotBefore <= srv.keys[i+1].pair.Classical.NotBefore {
			t.Errorf("windows not ordered newest-first (%d vs %d)",
				srv.keys[i].pair.Classical.NotBefore, srv.keys[i+1].pair.Classical.NotBefore)
		}
	}

	// Windows are spaced exactly one renewal apart.
	if srv.keys[0].pair.Classical.NotBefore-srv.keys[1].pair.Classical.NotBefore !=
		uint32(config.DefaultDNSCryptCertificateRenewal/time.Second) {
		t.Error("adjacent windows must be exactly one renewal interval apart")
	}
}

func TestPurgeExpiredKeys(t *testing.T) {
	certificateCfg := testCfg()
	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Two windows.
	ageWindow(srv, 0, 8*time.Hour)
	srv.updateKeys()
	if len(srv.keys) != 2 {
		t.Fatalf("setup: want 2 keys, got %d", len(srv.keys))
	}

	// Expire the older window → purged promptly (no overlap grace).
	past := dnscryptcrypto.NowUnix32() - 1
	srv.mu.Lock()
	srv.keys[1].pair.Classical.NotAfter = past
	srv.keys[1].pair.PQ.NotAfter = past
	srv.mu.Unlock()
	srv.purgeExpiredKeys()
	if len(srv.keys) != 1 {
		t.Fatalf("after purge: want 1 key, got %d", len(srv.keys))
	}

	// The newest entry is never purged even when itself expired — the key
	// list must never become empty (renewal mints the fresh window).
	srv.mu.Lock()
	srv.keys[0].pair.Classical.NotAfter = past
	srv.keys[0].pair.PQ.NotAfter = past
	srv.mu.Unlock()
	srv.purgeExpiredKeys()
	if len(srv.keys) != 1 {
		t.Fatalf("purge must keep the newest key: want 1 key, got %d", len(srv.keys))
	}
}

func TestHandshakeTC_ClassicalPreserved(t *testing.T) {
	// When the UDP cert query is too small for the PQ cert, the response
	// must have TC=true with the classical cert preserved (§5.5/§10.3).
	certificateCfg := testCfg()
	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Build a handshake query that is large enough for the classical cert
	// but too small for the classical+PQ pair.  Classical cert is ~124 bytes
	// TXT-wire (~140 bytes).  PQ is ~1320 bytes TXT-wire (~1350 bytes).
	// Together ~1500 bytes.  Query of 200 bytes → PQ omitted, TC=true.
	m := new(dns.Msg)
	txtRR := new(dns.TXT)
	txtRR.Hdr = dns.Header{Name: "2.dnscrypt-cert.example.com.", Class: dns.ClassINET}
	m.Question = []dns.RR{txtRR}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	query := m.Data
	t.Logf("cert query size: %d bytes", len(query))

	res, err := srv.handleHandshake(query[dns.MsgPrefixSize:], true) // isUDP=true
	if err != nil {
		t.Fatalf("handleHandshake: %v", err)
	}

	reply := new(dns.Msg)
	reply.Data = zdnsutil.WithWirePrefix(res) // bare datagram
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}

	// Must have TC=true because PQ cert doesn't fit.
	if !reply.Truncated {
		t.Error("UDP cert response must have TC=true when PQ cert omitted")
	}
	// Must include the classical cert (at least 1 TXT record).
	if len(reply.Answer) == 0 {
		t.Fatal("TC cert response must preserve classical cert (≥1 TXT record)")
	}
	for _, rr := range reply.Answer {
		if _, ok := rr.(*dns.TXT); !ok {
			t.Errorf("expected TXT record, got %T", rr)
		}
	}
	t.Logf("TC response: %d TXT records, TC=%v", len(reply.Answer), reply.Truncated)
}

func TestHandshakeTC_AllFit_NoTC(t *testing.T) {
	// TCP query → no anti-amplification → both certs fit → TC=false.
	certificateCfg := testCfg()
	srv, err := New(certificateCfg, nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	m := new(dns.Msg)
	txtRR := new(dns.TXT)
	txtRR.Hdr = dns.Header{Name: "2.dnscrypt-cert.example.com.", Class: dns.ClassINET}
	m.Question = []dns.RR{txtRR}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}

	// TCP → no anti-amplification budget → both certs always included.
	res, err := srv.handleHandshake(m.Data[dns.MsgPrefixSize:], false) // isUDP=false
	if err != nil {
		t.Fatalf("handleHandshake: %v", err)
	}

	reply := new(dns.Msg)
	reply.Data = zdnsutil.WithWirePrefix(res) // bare datagram
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}

	if reply.Truncated {
		t.Error("TCP cert query must have TC=false (both certs fit, no anti-amplification)")
	}
	if len(reply.Answer) < 2 {
		t.Errorf("want ≥2 TXT records (classical+PQ), got %d", len(reply.Answer))
	}
	t.Logf("TCP response: %d TXT records, TC=%v", len(reply.Answer), reply.Truncated)
}

// TestCheckReplayAllowance verifies the replay bound: UDP retransmits of
// one encrypted query are answered up to DefaultDNSCryptReplayAllow
// occurrences, further repetitions inside the window are dropped, and a
// fresh nonce always passes.
func TestCheckReplayAllowance(t *testing.T) {
	s := &Server{replayCache: lrumap.New[replayKey, *replayEntry](16)}
	q := &dnscryptcrypto.EncryptedQuery{ClientPk: [dnscryptcrypto.KeySize]byte{1, 2, 3}}
	copy(q.ClientMagic[:], "12345678")
	copy(q.Nonce[:dnscryptcrypto.NonceSize/2], "nonce-half!")

	for i := range config.DefaultDNSCryptReplayAllow {
		if err := s.checkReplay(q); err != nil {
			t.Fatalf("occurrence %d rejected: %v", i+1, err)
		}
	}
	if err := s.checkReplay(q); err == nil {
		t.Fatal("replay beyond the allowance was not dropped")
	}

	q2 := *q
	copy(q2.Nonce[:dnscryptcrypto.NonceSize/2], "nonce-othe")
	if err := s.checkReplay(&q2); err != nil {
		t.Fatalf("fresh nonce rejected: %v", err)
	}
}

// TestCheckReplayConcurrentNonce races DefaultDNSCryptReplayBurst goroutines
// replaying the SAME nonce: the atomic per-entry counter must cap the
// admitted occurrences at DefaultDNSCryptReplayAllow — the former
// Get→count++→Set value-copy discipline let every racing goroutine read the
// same count and pass, multiplying the allowance by the burst size.
func TestCheckReplayConcurrentNonce(t *testing.T) {
	s := &Server{replayCache: lrumap.New[replayKey, *replayEntry](16)}
	q := &dnscryptcrypto.EncryptedQuery{ClientPk: [dnscryptcrypto.KeySize]byte{1, 2, 3}}
	copy(q.ClientMagic[:], "12345678")
	copy(q.Nonce[:dnscryptcrypto.NonceSize/2], "race-half!")

	const burst = 64
	var wg sync.WaitGroup
	passed := make(chan struct{}, burst)
	for range burst {
		wg.Go(func() {
			if err := s.checkReplay(q); err == nil {
				passed <- struct{}{}
			}
		})
	}
	wg.Wait()
	close(passed)

	n := len(passed)
	if n > config.DefaultDNSCryptReplayAllow {
		t.Fatalf("%d concurrent replays passed, want at most %d", n, config.DefaultDNSCryptReplayAllow)
	}
	if n < 1 {
		t.Fatal("the first occurrence must pass")
	}
}

// sealTestTicket seals a ticket under srv's CURRENT ticket-key generation
// (the same call the response path makes in encryptPQ).
func sealTestTicket(t *testing.T, srv *Server) []byte {
	t.Helper()
	ring := srv.ticketKeys.Load()
	var nonce [dnscryptcrypto.XchachaNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	var resumeSecret [dnscryptcrypto.SharedKeySize]byte
	var clientMagic [dnscryptcrypto.ClientMagicSize]byte
	plaintext := dnscryptcrypto.EncodeTicketPlaintext(
		resumeSecret, clientMagic, 1, 2, 3, dnscryptcrypto.ProfileExtensionHash())
	sealed, err := dnscryptcrypto.PQSealTicket(ring.cur.key, ring.cur.id, nonce, plaintext)
	if err != nil {
		t.Fatalf("sealing ticket: %v", err)
	}
	return sealed
}

// TestTicketKeyRotation verifies the §11.7 ticket-key ring: roundtrip under
// the current generation, the ticket-key ID changes at rotation,
// previous-generation tickets stay openable after one rotation, and tickets
// from two generations back are rejected (the superseded key is erased).
func TestTicketKeyRotation(t *testing.T) {
	srv, err := New(testCfg(), nil, "", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Roundtrip under the current generation; the sealed ticket carries the
	// current ticket-key ID.
	t0 := sealTestTicket(t, srv)
	id0 := srv.ticketKeys.Load().cur.id
	if !bytes.Equal(t0[:dnscryptcrypto.TicketKeyIDSize], id0[:]) {
		t.Fatal("sealed ticket does not carry the current ticket-key ID")
	}
	plain, err := srv.openTicket(t0)
	if err != nil {
		t.Fatalf("openTicket roundtrip: %v", err)
	}
	if _, err := dnscryptcrypto.DecodeTicketPlaintext(plain); err != nil {
		t.Fatalf("opened ticket plaintext does not decode: %v", err)
	}

	// One rotation: a fresh generation seals, the ID changes, and the old
	// ticket still opens (previous generation remains in the ring).
	srv.rotateTicketKey()
	if srv.ticketKeys.Load().cur.id == id0 {
		t.Fatal("ticket-key ID did not change at rotation")
	}
	if _, err := srv.openTicket(t0); err != nil {
		t.Fatalf("previous-generation ticket must stay openable after one rotation: %v", err)
	}
	t1 := sealTestTicket(t, srv)
	if bytes.Equal(t1[:dnscryptcrypto.TicketKeyIDSize], id0[:]) {
		t.Fatal("post-rotation ticket sealed under the old ticket-key ID")
	}
	if _, err := srv.openTicket(t1); err != nil {
		t.Fatalf("current-generation ticket after rotation: %v", err)
	}

	// Second rotation: the oldest generation is erased — its tickets are
	// rejected, the middle generation still opens.
	srv.rotateTicketKey()
	if _, err := srv.openTicket(t0); err == nil {
		t.Fatal("ticket from two generations back must be rejected (key erased)")
	}
	if _, err := srv.openTicket(t1); err != nil {
		t.Fatalf("previous-generation ticket must stay openable after the second rotation: %v", err)
	}
}

// A chunk boundary must never split a doubled backslash: the TXT consumer
// folds "\\" pairs on the JOINED string, so a chunk ending in a lone '\'
// decodes as the wrong byte (a minted cert has ~0.5% chance per window of a
// 0x5C landing exactly there).
func TestChunkEscapedTXTNeverSplitsEscapePair(t *testing.T) {
	pairAt := func(off int) []byte {
		b := bytes.Repeat([]byte("A"), 400)
		b[off] = '\\'
		b[off+1] = '\\'
		return b
	}
	// 254: the pair straddles the first 255-byte boundary exactly.
	for _, off := range []int{254, 253, 255} {
		in := pairAt(off)
		chunks := chunkEscapedTXT(in)
		var joined []byte
		for i, c := range chunks {
			if len(c) > 255 {
				t.Errorf("off %d: chunk %d is %d bytes (>255)", off, i, len(c))
			}
			// A chunk ending in the FIRST half of a "\\" pair (next chunk
			// starts with the second half) is the bug this guards against;
			// a complete pair at the chunk tail is fine.
			if i < len(chunks)-1 && strings.HasSuffix(c, `\`) && strings.HasPrefix(chunks[i+1], `\`) {
				t.Errorf("off %d: escape pair split across chunks %d/%d", off, i, i+1)
			}
			joined = append(joined, c...)
		}
		if !bytes.Equal(joined, in) {
			t.Errorf("off %d: roundtrip mismatch", off)
		}
	}
	// No escapes: plain 255-byte chunking is preserved.
	plain := bytes.Repeat([]byte("B"), 600)
	chunks := chunkEscapedTXT(plain)
	if len(chunks) != 3 || len(chunks[0]) != 255 || len(chunks[2]) != 90 {
		t.Errorf("plain chunking changed: %d chunks, lens %d/%d/%d",
			len(chunks), len(chunks[0]), len(chunks[1]), len(chunks[2]))
	}
}

// TestNewFailsFastOnModeValidation pins the validation ORDER in New: cheap
// structural config errors (anonymized rider mode) surface before any key
// decoding or window-minting work runs.
func TestNewFailsFastOnModeValidation(t *testing.T) {
	_, err := New(&config.DNSCryptCertificate{
		PublicKey:  "aabbccdd",
		PrivateKey: "not-hex-garbage", // decode would fail if this were reached
	}, nil, "bogus", "10533", "2.dnscrypt-cert.test.example", nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "anonymized rider mode") {
		t.Fatalf("mode validation should fail before key decoding, got: %v", err)
	}
}

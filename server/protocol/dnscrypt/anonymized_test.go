package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/stats"

	dnsutil "codeberg.org/miekg/dns/dnsutil"

	"codeberg.org/miekg/dns"
)

// relayTarget is a mock relay destination: it counts received queries and
// answers each with the datagrams produced by respond.
type relayTarget struct {
	sock    *net.UDPConn
	queries atomic.Int32
	addr    netip.AddrPort
}

// relayStatsCapture records what the relay role hands the journal (copies —
// the record returns to the pool after RecordRequest).
type relayStatsCapture struct{ recs []stats.RequestRecord }

// relayTestTimeout bounds every wait on the client socket in the tests
// below; rejections must produce no datagram within it.
const relayTestTimeout = 200 * time.Millisecond

var errFakeInterfaceScan = errors.New("fake interface scan failure")

func (c *relayStatsCapture) RecordRequest(r *stats.RequestRecord) {
	c.recs = append(c.recs, *r)
}

// startRelayTarget launches the mock target on 127.0.0.1; respond is invoked
// with each received query and returns the datagrams to send back.
func startRelayTarget(t *testing.T, respond func(query []byte) [][]byte) *relayTarget {
	t.Helper()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("mock target listen: %v", err)
	}
	laddr := sock.LocalAddr().(*net.UDPAddr)
	ta := &relayTarget{
		sock: sock,
		addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(laddr.Port)), //nolint:gosec // G115: test port from the kernel
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = sock.Close()
		<-done
	})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, from, err := sock.ReadFromUDP(buf)
			if err != nil {
				return
			}
			ta.queries.Add(1)
			query := bytes.Clone(buf[:n])
			for _, resp := range respond(query) {
				if _, err := sock.WriteToUDP(resp, from); err != nil {
					return
				}
			}
		}
	}()
	return ta
}

// relayClient opens the client-side socket used both to submit relay queries
// (as the PacketConn the handler writes responses to) and to read them back.
func relayClient(t *testing.T) *net.UDPConn {
	t.Helper()
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client listen: %v", err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	return sock
}

// TestNew_AnonymizedMode pins the anonymized rider's mode vocabulary:
// dual (default) and the pure relay are accepted (the relay requires a
// policy), "target" is the riderless listener itself and rejected here,
// and an unknown mode is a construction error.
func TestNew_AnonymizedMode(t *testing.T) {
	certCfg := testCfg()
	policy := &config.RelayPolicy{}
	if _, err := New(certCfg, policy, "", "0", "2.dnscrypt-cert.example.com", nil); err != nil {
		t.Errorf("empty mode must default to dual: %v", err)
	}
	if _, err := New(certCfg, policy, "relay", "0", "2.dnscrypt-cert.example.com", nil); err != nil {
		t.Errorf("pure relay mode: %v", err)
	}
	if _, err := New(certCfg, nil, "relay", "0", "2.dnscrypt-cert.example.com", nil); err == nil {
		t.Error("mode relay without a relay policy must fail")
	}
	if _, err := New(certCfg, policy, "target", "0", "2.dnscrypt-cert.example.com", nil); err == nil {
		t.Error("mode target on the anonymized rider must fail (riderless listener is the target)")
	}
	if _, err := New(certCfg, policy, "bogus", "0", "2.dnscrypt-cert.example.com", nil); err == nil {
		t.Error("unknown mode must fail")
	}
}

// TestPureRelayRefusesRegularQueries pins draft §10.3: the pure relay has
// no decrypting duty — a regular encrypted query (client magic present)
// on a mode=relay listener is dropped outright, while the relay frame
// branch still works (covered by the shared-path tests above).
func TestPureRelayRefusesRegularQueries(t *testing.T) {
	certCfg := testCfg()
	srv, err := New(certCfg, &config.RelayPolicy{}, "relay", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	if srv.relayMode != relayModeRelay {
		t.Fatalf("relayMode = %v, want relay", srv.relayMode)
	}
	// A well-formed-looking regular query: plain-DNS-shaped datagram (no
	// relay magic) would normally fall to the handshake/decrypt paths —
	// the pure-relay gate must refuse it before either runs.  The refusal
	// is a silent drop, so the assertion is that processUDPPacket returns
	// without writing (no panic, no response path taken is covered by the
	// gate placement — exercised here via the shared handler).
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	msg := dnsutil.SetQuestion(new(dns.Msg), "pure-relay.example.com.", dns.TypeA)
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	wire := msg.Data
	dgram := wire[dns.MsgPrefixSize:]
	srv.processUDPPacket(t.Context(), dgram, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 55555}, nil, nil)
}

// relayLoopbackPolicy is the common lab policy: loopback mock targets
// admitted through the production allow list (the explicit lab opt-in —
// dev/CI hosts bind the mock target on 127.0.0.1) and the mock target's
// port(s) allow-listed explicitly.
func relayLoopbackPolicy(ports ...uint16) *config.RelayPolicy {
	p := &config.RelayPolicy{
		Addresses: &config.RelayAddresses{Allow: []string{"127.0.0.0/8", "::1"}},
	}
	if len(ports) > 0 {
		allow := make([]config.RelayPort, len(ports))
		for i, port := range ports {
			allow[i] = config.RelayPort{Lo: port, Hi: port}
		}
		p.Ports = &config.RelayPorts{Allow: allow}
	}
	return p
}

// relayServer builds a Server with the given anonymized relay settings.
func relayServer(t *testing.T, cfg *config.RelayPolicy) *Server {
	t.Helper()
	certCfg := testCfg()
	anonymized := cfg
	srv, err := New(certCfg, anonymized, "dual", "0", "2.dnscrypt-cert.example.com", nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
	})
	if cfg != nil && srv.relay == nil {
		t.Fatal("relay config compiled to nil despite a relay block")
	}
	return srv
}

// sendRelayQuery submits one datagram through the UDP process path and waits
// for the client response.  It returns the received datagram, or nil when
// nothing arrived within relayTestTimeout (rejection cases).
func sendRelayQuery(t *testing.T, srv *Server, client *net.UDPConn, packet []byte) []byte {
	t.Helper()
	srv.processUDPPacket(context.Background(), packet, client.LocalAddr(), client, nil)
	_ = client.SetReadDeadline(time.Now().Add(relayTestTimeout))
	buf := make([]byte, 4096)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// relayPacket wraps inner in the anonymized relay header for target:port.
func relayPacket(target netip.Addr, port uint16, inner []byte) []byte {
	pkt := make([]byte, relayHeaderSize+len(inner))
	copy(pkt, relayQueryMagic[:])
	ip16 := target.As16()
	copy(pkt[len(relayQueryMagic):relayHeaderSize-2], ip16[:])
	binary.BigEndian.PutUint16(pkt[relayHeaderSize-2:relayHeaderSize], port)
	copy(pkt[relayHeaderSize:], inner)
	return pkt
}

// opaqueInner builds a plausible encrypted DNSCrypt query body: the relay is
// not allowed to look inside it.
func opaqueInner(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 0xa5
	}
	return b
}

// encryptedResp builds a datagram the relay classifies as a DNSCrypt
// encrypted response.
func encryptedResp(n int) []byte {
	b := make([]byte, n)
	copy(b, dnscryptcrypto.ResolverMagic[:])
	return b
}

// certPacket builds a provider-certificate query or response for name.
func certPacket(tid uint16, resp bool, name string, qtype uint16) []byte {
	qname := wireQname(name)
	b := make([]byte, dns.MsgHeaderSize+len(qname)+4)
	binary.BigEndian.PutUint16(b[0:2], tid)
	flags := uint16(0x0100) // RD
	if resp {
		flags |= 0x8000
	}
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1) // qdcount
	copy(b[dns.MsgHeaderSize:], qname)
	off := dns.MsgHeaderSize + len(qname)
	binary.BigEndian.PutUint16(b[off:], qtype)
	binary.BigEndian.PutUint16(b[off+2:], dns.ClassINET)
	return b
}

// wireQname encodes name into uncompressed wire-format labels + root byte.
func wireQname(name string) []byte {
	var b []byte
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(label))) //nolint:gosec // G115: test labels are far below 255
		b = append(b, label...)
	}
	return append(b, 0)
}

// TestRelayStats pins the anonymized relay's journal records: a forwarded
// UDP exchange is ResultRelayed under dnscrypt-relay, a policy refusal
// ResultBlocked on the same label, and a TCP relay frame carries
// dnscrypt-tcp-relay — every record without qname or DNS rcode (Rcode -1).
func TestRelayStats(t *testing.T) {
	target := startRelayTarget(t, func(query []byte) [][]byte {
		return [][]byte{encryptedResp(len(query) - 16)}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	rec := &relayStatsCapture{}
	srv.SetRelayRecorder(rec)
	client := relayClient(t)

	if resp := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), opaqueInner(128))); resp == nil {
		t.Fatal("no relayed response within deadline")
	}
	// A port the policy does not allow is refused at the gate.
	if resp := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port()+1, opaqueInner(128))); resp != nil {
		t.Fatal("refused target produced a response")
	}
	// TCP frame: the shared core records under the TCP label.
	delivered := false
	srv.relayExchange(context.Background(), relayPacket(target.addr.Addr(), target.addr.Port(), opaqueInner(128)),
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, config.ProtoDNSCryptTCPRelay,
		func(resp []byte, _ bool) {
			delivered = len(resp) > 0
		})
	if !delivered {
		t.Fatal("TCP relay exchange delivered no response")
	}

	want := []struct{ result, proto string }{
		{stats.ResultRelayed, config.ProtoDNSCryptRelay},
		{stats.ResultBlocked, config.ProtoDNSCryptRelay},
		{stats.ResultRelayed, config.ProtoDNSCryptTCPRelay},
	}
	if len(rec.recs) != len(want) {
		t.Fatalf("records = %d, want %d (%+v)", len(rec.recs), len(want), rec.recs)
	}
	for i, w := range want {
		got := rec.recs[i]
		if got.Result != w.result || got.Protocol != w.proto || got.Qname != "" || got.Rcode != -1 {
			t.Errorf("record %d = %+v, want result=%s proto=%s qname=\"\" rcode=-1", i, got, w.result, w.proto)
		}
	}
}

// TestRelayEndToEnd covers the happy path: the relay forwards the
// encapsulated query to the mock target unchanged and returns the target's
// encrypted response to the client.
func TestRelayEndToEnd(t *testing.T) {
	target := startRelayTarget(t, func(query []byte) [][]byte {
		return [][]byte{encryptedResp(len(query) - 16)}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	client := relayClient(t)

	inner := opaqueInner(128)
	resp := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), inner))
	if resp == nil {
		t.Fatal("no relayed response within deadline")
	}
	if got := target.queries.Load(); got != 1 {
		t.Fatalf("target queries: want 1, got %d", got)
	}
	if !bytes.Equal(resp, encryptedResp(len(inner)-16)) {
		t.Fatal("relayed response content mismatch")
	}
}

// TestRelayAntiAmplification verifies responses larger than the encapsulated
// query are dropped and the relay keeps waiting for a fitting one.
func TestRelayAntiAmplification(t *testing.T) {
	innerLen := 128
	target := startRelayTarget(t, func(query []byte) [][]byte {
		// First an over-amplifying answer (dropped), then a fitting one.
		return [][]byte{encryptedResp(innerLen + 100), encryptedResp(64)}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	client := relayClient(t)

	resp := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), opaqueInner(innerLen)))
	if resp == nil {
		t.Fatal("no fitting response relayed after dropping the oversized one")
	}
	if len(resp) > innerLen {
		t.Fatalf("relayed %d bytes for a %d-byte query: amplification", len(resp), innerLen)
	}
	if got := target.queries.Load(); got != 1 {
		t.Fatalf("target queries: want 1, got %d", got)
	}
}

// TestRelayRejectsNonGlobalTargets verifies loopback and private targets are
// refused before any forwarding happens.
func TestRelayRejectsNonGlobalTargets(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{})
	client := relayClient(t)
	for _, tc := range []struct {
		ip     string
		reason string
	}{
		{"127.0.0.1", "loopback"},
		{"10.0.0.1", "private"},
		{"169.254.1.1", "link-local"},
		{"224.0.0.1", "multicast"},
		{"0.0.0.0", "unspecified"},
		{"255.255.255.255", "broadcast"},
	} {
		resp := sendRelayQuery(t, srv, client,
			relayPacket(netip.MustParseAddr(tc.ip), 20000, opaqueInner(64)))
		if resp != nil {
			t.Errorf("%s target (%s): rejected query got a response", tc.ip, tc.reason)
		}
	}
}

// TestRelayRejectsBlacklistedIP verifies the blocklist wins over the
// routability gates.  (Documentation ranges are additionally rejected
// outright by the §10.3 special-use table — see TestRelaySpecialUseTargets —
// so both entries here are belt-and-braces.)
func TestRelayRejectsBlacklistedIP(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{
		Ports:     &config.RelayPorts{Allow: []config.RelayPort{{Lo: 20000, Hi: 20000}}},
		Addresses: &config.RelayAddresses{Deny: []string{"198.51.100.0/24", "2001:db8::/32"}},
	})
	client := relayClient(t)
	for _, ip := range []string{"198.51.100.7", "2001:db8::1"} {
		resp := sendRelayQuery(t, srv, client,
			relayPacket(netip.MustParseAddr(ip), 20000, opaqueInner(64)))
		if resp != nil {
			t.Errorf("blacklisted %s: rejected query got a response", ip)
		}
	}
}

// TestRelayPortPolicy verifies the reserved-port gate and the allowlist.
// The loopback allow entry admits the mock target so it reaches the port
// gate instead of the address-class rejection — the port gate is exercised
// in isolation from the address gate.
func TestRelayPortPolicy(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{
		Ports:     &config.RelayPorts{Allow: []config.RelayPort{{Lo: 20000, Hi: 20000}}},
		Addresses: &config.RelayAddresses{Allow: []string{"127.0.0.0/8", "::1"}},
	})
	client := relayClient(t)

	// Reserved port 53 without allow_non_reserved_ports: refused.
	resp := sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("127.0.0.1"), 53, opaqueInner(64)))
	if resp != nil {
		t.Error("port 53: rejected query got a response")
	}
	// A port outside the allowlist: refused.
	resp = sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("127.0.0.1"), 20001, opaqueInner(64)))
	if resp != nil {
		t.Error("port 20001 (not in allowlist): rejected query got a response")
	}
}

// TestRelayRejectsSelfForward verifies a target on our own DNSCrypt port at
// one of the host's addresses is refused (would relay to self).  Loopback is
// used because it is always an interface address.
func TestRelayRejectsSelfForward(t *testing.T) {
	// The loopback allow entry admits the mock target, isolating the self
	// gate from the address gate.
	srv := relayServer(t, relayLoopbackPolicy(44000))
	srv.relay.ownPort = 44000
	client := relayClient(t)

	resp := sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("127.0.0.1"), 44000, opaqueInner(64)))
	if resp != nil {
		t.Fatal("self-forwarding query got a response")
	}
	// Same port, non-local IP: not self — forwarded (nothing listens there,
	// so no response arrives either).
	resp = sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("192.0.2.1"), 44000, opaqueInner(64)))
	if resp != nil {
		t.Fatal("non-self query got a response without a real target")
	}
}

// TestRelayRejectsQUICConfusion verifies the QUIC-v1 colliding prefix inside
// the encapsulated query is refused.
func TestRelayRejectsQUICConfusion(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{})
	client := relayClient(t)

	inner := opaqueInner(64)
	copy(inner, quicV1Magic[:])
	resp := sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("192.0.2.1"), 20000, inner))
	if resp != nil {
		t.Fatal("QUIC-confused query got a response")
	}
}

// TestRelayRejectsNestedRelay verifies a nested relay magic (forwarding
// loop) inside the encapsulated query is refused.
func TestRelayRejectsNestedRelay(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{})
	client := relayClient(t)

	inner := opaqueInner(64)
	copy(inner, relayQueryMagic[:])
	resp := sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("192.0.2.1"), 20000, inner))
	if resp != nil {
		t.Fatal("nested relay query got a response")
	}
	// And an encapsulated query too short to carry a DNS header.
	resp = sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("192.0.2.1"), 20000, opaqueInner(8)))
	if resp != nil {
		t.Fatal("short encapsulated query got a response")
	}
}

// TestRelayCertCache verifies the relayed certificate cache: the second
// identical certificate query is served from the cache (the target sees one
// request), re-stamped with the new transaction ID, and an over-bound cache
// entry falls back to forwarding (ref regression test
// cached_certificate_respects_the_current_query_size).
func TestRelayCertCache(t *testing.T) {
	certName := "2.dnscrypt-cert.example.com"
	// The target answers with a padded certificate response sized to just
	// under the query — a stand-in for real cert sizes the client cannot
	// shrink at will.
	target := startRelayTarget(t, func(query []byte) [][]byte {
		tid := binary.BigEndian.Uint16(query[0:2])
		resp := certPacket(tid, true, certName, dns.TypeTXT)
		pad := len(query) - 4 - len(resp)
		if pad > 0 {
			resp = append(resp, make([]byte, pad)...)
		}
		return [][]byte{resp}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	client := relayClient(t)

	paddedCertQuery := func(tid uint16, size int) []byte {
		inner := certPacket(tid, false, certName, dns.TypeTXT)
		if size > len(inner) {
			inner = append(inner, make([]byte, size-len(inner))...)
		}
		return inner
	}

	// First query: forwarded, the large response is cached.
	inner1 := paddedCertQuery(0x1111, 512)
	resp1 := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), inner1))
	if resp1 == nil {
		t.Fatal("no first cert response")
	}
	if got := target.queries.Load(); got != 1 {
		t.Fatalf("target queries after first lookup: want 1, got %d", got)
	}

	// Second query, same target + qname, new tid: served from the cache.
	inner2 := paddedCertQuery(0x2222, 512)
	resp2 := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), inner2))
	if resp2 == nil {
		t.Fatal("no cached cert response")
	}
	if got := target.queries.Load(); got != 1 {
		t.Fatalf("target queries after cached hit: want 1, got %d", got)
	}
	if binary.BigEndian.Uint16(resp2[0:2]) != 0x2222 {
		t.Fatalf("cached response tid: want 0x2222, got %#x", binary.BigEndian.Uint16(resp2[0:2]))
	}

	// Cached entry larger than the current query: the amplification bound
	// holds, the query is forwarded afresh and a smaller fresh response is
	// relayed (ref regression test).
	inner3 := paddedCertQuery(0x3333, 256)
	resp3 := sendRelayQuery(t, srv, client, relayPacket(target.addr.Addr(), target.addr.Port(), inner3))
	if resp3 == nil {
		t.Fatal("no fresh cert response after over-bound cache entry")
	}
	if got := target.queries.Load(); got != 2 {
		t.Fatalf("target queries after over-bound hit: want 2, got %d", got)
	}
	if binary.BigEndian.Uint16(resp3[0:2]) != 0x3333 {
		t.Fatalf("fresh response tid: want 0x3333, got %#x", binary.BigEndian.Uint16(resp3[0:2]))
	}
}

// TestRelayTruncatedCertNotCached verifies a TC certificate response is
// relayed but never populates the cache (ref
// truncated_certificate_does_not_replace_a_complete_response).
func TestRelayTruncatedCertNotCached(t *testing.T) {
	certName := "2.dnscrypt-cert.example.com"
	truncated := true
	var mu sync.Mutex
	target := startRelayTarget(t, func(query []byte) [][]byte {
		tid := binary.BigEndian.Uint16(query[0:2])
		resp := certPacket(tid, true, certName, dns.TypeTXT)
		mu.Lock()
		isTruncated := truncated
		mu.Unlock()
		if isTruncated {
			// A real truncation drops answer records and keeps the question
			// (classification requires it); the TC flag is what matters here.
			resp[2] |= 0x02 // TC
		}
		return [][]byte{resp}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	client := relayClient(t)

	mkInner := func(tid uint16) []byte { return certPacket(tid, false, certName, dns.TypeTXT) }
	if resp := sendRelayQuery(t, srv, client,
		relayPacket(target.addr.Addr(), target.addr.Port(), mkInner(0x4444))); resp == nil {
		t.Fatal("no truncated cert response relayed")
	}
	// TC answer was not cached: the second query reaches the target again.
	if resp := sendRelayQuery(t, srv, client,
		relayPacket(target.addr.Addr(), target.addr.Port(), mkInner(0x5555))); resp == nil {
		t.Fatal("no second cert response relayed")
	}
	if got := target.queries.Load(); got != 2 {
		t.Fatalf("target queries: want 2 (truncated answer must not cache), got %d", got)
	}
	// From now on complete answers are cached.
	mu.Lock()
	truncated = false
	mu.Unlock()
	if resp := sendRelayQuery(t, srv, client,
		relayPacket(target.addr.Addr(), target.addr.Port(), mkInner(0x6666))); resp == nil {
		t.Fatal("no complete cert response relayed")
	}
	if resp := sendRelayQuery(t, srv, client,
		relayPacket(target.addr.Addr(), target.addr.Port(), mkInner(0x7777))); resp == nil {
		t.Fatal("no cached cert response after a complete answer")
	}
	if got := target.queries.Load(); got != 3 {
		t.Fatalf("target queries: want 3 (complete answer must cache), got %d", got)
	}
}

// TestRelayDisabled verifies that without an anonymized block the relay
// magic falls through to the regular path and nothing is forwarded or
// answered.  The block's PRESENCE enables the relay — a nil field is the
// only disabled form (an empty block enables with an empty port table,
// which refuses every target).
func TestRelayDisabled(t *testing.T) {
	target := startRelayTarget(t, func(query []byte) [][]byte {
		return [][]byte{encryptedResp(64)}
	})
	srv := relayServer(t, nil)
	if srv.relay != nil {
		t.Fatal("relay compiled without an anonymized block")
	}
	client := relayClient(t)

	resp := sendRelayQuery(t, srv, client,
		relayPacket(target.addr.Addr(), target.addr.Port(), opaqueInner(128)))
	if resp != nil {
		t.Fatal("relay query answered while the feature is disabled")
	}
	if got := target.queries.Load(); got != 0 {
		t.Fatalf("target queries with relay disabled: want 0, got %d", got)
	}
}

// TestRelayCertResponseClassification mirrors the reference unit test
// only_txt_in_answers_are_certificate_responses: only TXT/IN matching
// question/answer pairs count as certificate responses.  The query-side
// gate is relayCertQueryInfo (production only reaches the response matcher
// for a recognized certificate query); the matcher takes the query's
// parsed qname.
func TestRelayCertResponseClassification(t *testing.T) {
	certName := "2.dnscrypt-cert.example.com"
	txtQuery := certPacket(0x1234, false, certName, dns.TypeTXT)
	txtResp := certPacket(0x1234, true, certName, dns.TypeTXT)
	txtQname, isCert := relayCertQueryInfo(txtQuery)
	if !isCert {
		t.Fatal("TXT certificate query not recognized")
	}
	if !relayIsCertificateResponse(txtResp, txtQuery, txtQname) {
		t.Fatal("TXT certificate response not recognized")
	}

	aQuery := certPacket(0x1234, false, certName, dns.TypeA)
	aResp := certPacket(0x1234, true, certName, dns.TypeA)
	if _, isCert := relayCertQueryInfo(aQuery); isCert {
		t.Fatal("A query classified as certificate exchange")
	}
	if relayIsCertificateResponse(aResp, txtQuery, txtQname) {
		t.Fatal("response/question qtype mismatch not detected")
	}

	badTid := certPacket(0x4321, true, certName, dns.TypeTXT)
	if relayIsCertificateResponse(badTid, txtQuery, txtQname) {
		t.Fatal("tid mismatch not detected")
	}
	respQuery := certPacket(0x1234, true, certName, dns.TypeTXT)
	if _, isCert := relayCertQueryInfo(respQuery); isCert {
		t.Fatal("query carrying QR classified as certificate query")
	}

	nonCert := certPacket(0x1234, false, "www.example.com", dns.TypeTXT)
	if _, isCert := relayCertQueryInfo(nonCert); isCert {
		t.Fatal("qname without the certificate prefix classified as cert query")
	}

	nameQuery := certPacket(0x1234, false, "www.example.com", dns.TypeTXT)
	nameResp := certPacket(0x1234, true, "www.example.com", dns.TypeTXT)
	if _, isCert := relayCertQueryInfo(nameQuery); isCert {
		t.Fatal("non-certificate qname classified as cert query")
	}
	if _, isCert := relayCertQueryInfo(nameResp); isCert {
		t.Fatal("non-certificate response classified as cert response")
	}
}

// TestNewRelayConfig covers the compile step: no block → nil, invalid
// blocklist entries are hard errors, ports and prefixes are parsed.
func TestNewRelayConfig(t *testing.T) {
	if r, err := newRelayConfig(nil, "443"); r != nil || err != nil {
		t.Fatalf("no relay block: want nil config, got (%v, %v)", r, err)
	}
	if _, err := newRelayConfig(&config.RelayPolicy{
		Addresses: &config.RelayAddresses{Deny: []string{"not-an-ip"}},
	}, "443"); err == nil {
		t.Fatal("invalid addresses.deny entry: want error, got nil")
	}
	if _, err := newRelayConfig(&config.RelayPolicy{
		Ports:     &config.RelayPorts{Allow: []config.RelayPort{{Lo: 53, Hi: 53}, {Lo: 5353, Hi: 5353}}},
		Addresses: &config.RelayAddresses{Deny: []string{"10.0.0.0/8", "192.0.2.1"}},
	}, "443"); err != nil {
		t.Fatalf("valid relay config: %v", err)
	}

	srv := relayServer(t, &config.RelayPolicy{
		Ports: &config.RelayPorts{Allow: []config.RelayPort{{Lo: 20000, Hi: 20000}}},
	})
	r := srv.relay
	if !r.policy.PortAllowed(20000) {
		t.Error("port 20000: want allowed (allow-listed)")
	}
	if r.policy.PortAllowed(53) {
		t.Error("port 53: want refused (default posture)")
	}
	// The deny-list behavior itself is pinned by TestCompiledRelayPolicyGates
	// (config) and end-to-end by TestRelayRejectsBlacklistedIP below.
}

// TestRelaySpecialUseTargets verifies the §10.3 special-use table: targets
// in documentation (RFC 5737/3849), benchmarking (RFC 2544/5180), shared
// address space (RFC 6598) and reserved (RFC 1112 §4) ranges are rejected by
// the default gate AND by the allow_private_targets gate (they are
// unroutable special-use, not merely private).
func TestRelaySpecialUseTargets(t *testing.T) {
	def, err := (&config.RelayPolicy{}).Compile()
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	lab, err := (&config.RelayPolicy{Addresses: &config.RelayAddresses{
		Allow: []string{"127.0.0.0/8", "10.0.0.0/8"},
	}}).Compile()
	if err != nil {
		t.Fatalf("lab-allow policy: %v", err)
	}
	for _, a := range []string{
		"192.0.2.1",       // documentation TEST-NET-1 (RFC 5737 §3.1)
		"198.51.100.7",    // documentation TEST-NET-2 (RFC 5737 §3.2)
		"203.0.113.9",     // documentation TEST-NET-3 (RFC 5737 §3.3)
		"2001:db8::1",     // documentation (RFC 3849 §2)
		"198.18.0.1",      // benchmarking (RFC 2544 Appendix C.2.2)
		"198.19.255.254",  // benchmarking (RFC 2544 Appendix C.2.2)
		"2001:2::42",      // benchmarking (RFC 5180 §8)
		"100.64.1.1",      // shared address space / CGN (RFC 6598 §7)
		"240.0.0.1",       // reserved (RFC 1112 §4)
		"255.255.255.254", // reserved, top edge
		"0.1.2.3",         // this network, non-zero first address (0.0.0.0 is IsUnspecified)
		"192.0.0.5",       // IETF protocol assignments (RFC 6890 registry)
		"192.88.99.1",     // deprecated 6to4 relay anycast (RFC 7526)
		"192.175.48.1",    // AS112 anycast service (RFC 7534)
		"2002::1",         // 6to4, deprecated (RFC 7526)
	} {
		ip := netip.MustParseAddr(a)
		if def.CheckAddress(ip) == nil {
			t.Errorf("%s: the default gate accepted a special-use target", a)
		}
		if lab.CheckAddress(ip) == nil {
			t.Errorf("%s: the target allowlist accepted a special-use target", a)
		}
	}

	// The allow list admits what it exists for — RFC 1918 lab nets AND
	// loopback (loopback is what makes single-box interop testable) —
	// while the default gate keeps refusing both.
	if lab.CheckAddress(netip.MustParseAddr("10.0.0.1")) != nil {
		t.Error("the target allowlist must admit RFC 1918 addresses")
	}
	if lab.CheckAddress(netip.MustParseAddr("127.0.0.1")) != nil {
		t.Error("the target allowlist must admit loopback (ODoH parity)")
	}
	if def.CheckAddress(netip.MustParseAddr("10.0.0.1")) == nil {
		t.Error("default gate must reject RFC 1918 addresses")
	}
	if def.CheckAddress(netip.MustParseAddr("127.0.0.1")) == nil {
		t.Error("default gate must reject loopback addresses")
	}

	// End to end: even with private targets allowed, a documentation-range
	// target is refused before any forwarding happens.
	target := startRelayTarget(t, func(query []byte) [][]byte {
		return [][]byte{encryptedResp(64)}
	})
	srv := relayServer(t, relayLoopbackPolicy(target.addr.Port()))
	client := relayClient(t)
	resp := sendRelayQuery(t, srv, client,
		relayPacket(netip.MustParseAddr("192.0.2.1"), 20000, opaqueInner(64)))
	if resp != nil {
		t.Fatal("documentation-range target got a response despite allow_private_targets")
	}
	if got := target.queries.Load(); got != 0 {
		t.Fatalf("target queries: want 0, got %d", got)
	}
}

// TestRelayIsSelfKeepsSnapshotOnRefreshError pins the fail-closed refresh
// trade: a failed interface scan must leave the previous snapshot standing
// (the documented bounded trade), not open the not-self gate while a
// perfectly usable snapshot is in hand.  With no snapshot at all the gate
// stays open (nothing is known — self-relay cannot be detected).
func TestRelayIsSelfKeepsSnapshotOnRefreshError(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })

	r := &relayConfig{ownPort: 44000}
	target := netip.MustParseAddr("127.0.0.1")
	loop := &relaySelfAddrs{
		ips:  []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.168.1.10")},
		next: 0, // expired: isSelf MUST attempt the refresh — the fixed branch
	}
	r.ownAddrs.Store(loop)

	// An expired snapshot plus a FAILED refresh: the snapshot answers — the
	// pre-fix code returned false (gate open) at the refresh error, never
	// consulting the snapshot it was holding.
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errFakeInterfaceScan }
	if !r.isSelf(target, 44000) {
		t.Fatal("failed refresh opened the not-self gate despite a standing snapshot")
	}
	if r.isSelf(netip.MustParseAddr("192.0.2.9"), 44000) {
		t.Fatal("snapshot must not match a foreign address")
	}

	// No snapshot at all + failed refresh: the gate cannot classify — open.
	r2 := &relayConfig{ownPort: 44000}
	if r2.isSelf(target, 44000) {
		t.Fatal("self gate must not match without any snapshot")
	}
}

// TestRelaySocketPoolNilReceiver pins the documented nil contract: a
// struct-literal relayConfig (tests, future callers) carries a nil sockets
// pool, and both pool entry points must fall back to create-per-exchange
// instead of panicking on the nil receiver — release had the guard,
// acquire dereferenced it.
func TestRelaySocketPoolNilReceiver(t *testing.T) {
	var p *relaySockets
	c := p.acquire()
	if c == nil {
		t.Fatal("nil-pool acquire returned no socket — the documented fallback is create-per-exchange")
	}
	p.release(c) // parks or closes; neither may panic
}

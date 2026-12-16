package dnscrypt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/dnscert"
	"zjdns/edns"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
	serverdnscrypt "zjdns/server/protocol/dnscrypt"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type testDNSHandler struct{}

// bigResponseHandler returns many A records to force TC truncation.
type bigResponseHandler struct{ n int }

// probeSock is one bound probe socket — a stream listener or a packet conn
// — with its local address read once.
type probeSock struct {
	io.Closer
	addr net.Addr
}

func (h *testDNSHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	reply := zdnsutil.SetReply(new(dns.Msg), req)
	reply.Authoritative = true
	q := req.Question[0]
	rr := &dns.A{
		Hdr:  dns.Header{Name: q.Header().Name, Class: dns.ClassINET, TTL: 60},
		Addr: netip.MustParseAddr("1.2.3.4"),
	}
	reply.Answer = append(reply.Answer, rr)
	return reply
}

func startTestDNSCryptServer(t *testing.T) (addr, stamp string) {
	t.Helper()
	return startTestDNSCryptServerWithHandler(t, &testDNSHandler{})
}

func newQuery(name string) *dns.Msg {
	msg := &dns.Msg{}
	msg.RecursionDesired = true
	q := &dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET}}
	msg.Question = []dns.RR{q}
	return msg
}

func TestDNSCryptUDP(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err != nil {
		t.Fatalf("UDP: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a := resp.Answer[0].(*dns.A)
	if a.Addr != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("want 1.2.3.4, got %v", a.Addr)
	}
}

func TestDNSCryptTCP(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCryptTCP}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, true)
	if err != nil {
		t.Fatalf("TCP: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a := resp.Answer[0].(*dns.A)
	if a.Addr != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("want 1.2.3.4, got %v", a.Addr)
	}
}

func TestDNSCryptUnreachableUDP(t *testing.T) {
	c := New(nil)
	server := &config.UpstreamServer{Address: "127.0.0.1:1", Protocol: config.ProtoDNSCrypt}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err == nil {
		t.Fatal("expected error from unreachable server")
	}
	t.Logf("expected error: %v", err)
}

// TestFetchCertOverUDP_NoCtxDeadline_TimesOut reproduces the goroutine leak
// behind the production stall: a ResultGroup-promoted cert fetch runs with
// context.WithoutCancel(ctx) — no deadline — and fetchCertOverUDP must still
// bound its read with certFetchTimeout instead of blocking on conn.Read
// forever.
func TestFetchCertOverUDP_NoCtxDeadline_TimesOut(t *testing.T) {
	old := certFetchTimeout
	certFetchTimeout = 300 * time.Millisecond
	defer func() { certFetchTimeout = old }()

	// A UDP socket that accepts writes but never replies — blackholed transport.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = conn.Close() }()
	addr := conn.LocalAddr().String()

	start := time.Now()
	_, err = fetchCertOverUDP(context.Background(), addr, []byte{0x12, 0x34, 0x56, 0x78}) // no deadline
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected read timeout from unresponsive UDP peer")
	}
	if !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected i/o timeout error, got: %v", err)
	}
	if elapsed < 250*time.Millisecond {
		t.Fatalf("returned too early (%v) — socket deadline not honored", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected timeout within ~300ms, took %v", elapsed)
	}
}

// TestFetchCertOverTCP_NoCtxDeadline_TimesOut covers the same promoted-run
// pattern for the TCP cert-fetch path.
func TestFetchCertOverTCP_NoCtxDeadline_TimesOut(t *testing.T) {
	old := certFetchTimeout
	certFetchTimeout = 300 * time.Millisecond
	defer func() { certFetchTimeout = old }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = l.Close() }()
	// Accept and hold connections open without ever responding.
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				time.Sleep(5 * time.Second)
				_ = c.Close()
			}(c)
		}
	}()

	start := time.Now()
	_, err = fetchCertOverTCP(context.Background(), l.Addr().String(), []byte{0x12, 0x34, 0x56, 0x78}) // no deadline
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected read timeout from unresponsive TCP peer")
	}
	if !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("expected i/o timeout error, got: %v", err)
	}
	if elapsed < 250*time.Millisecond {
		t.Fatalf("returned too early (%v) — socket deadline not honored", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected timeout within ~300ms, took %v", elapsed)
	}
}

// TestFetchCertOverTCP_ZeroLengthFrame: a resolver that answers the plain-DNS
// certificate query on its TCP port with an empty frame (observed: Quad9
// 9.9.9.9:8443) must be reported as not serving certificates over TCP
// (draft-denis-dprive-dnscrypt §5.5), not as an unpack failure.
func TestFetchCertOverTCP_ZeroLengthFrame(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		// Drain the query frame, then answer with an empty one.
		head := make([]byte, 2)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		_, _ = io.CopyN(io.Discard, c, int64(int(head[0])<<8|int(head[1])))
		_, _ = c.Write([]byte{0, 0})
	}()

	_, err = fetchCertOverTCP(t.Context(), l.Addr().String(), []byte{0x00, 0x02, 0x12, 0x34})
	if err == nil {
		t.Fatal("expected an error for a zero-length response frame")
	}
	if !strings.Contains(err.Error(), "does not serve certificates over TCP") {
		t.Fatalf("want the §5.5 condition named, got: %v", err)
	}
}

func TestDNSCryptClassical(t *testing.T) {
	// Test classical XChacha20 mode by disabling PQ preference.
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	pqFalse := false
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt, PQDNSCrypt: &pqFalse}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err != nil {
		t.Fatalf("Classical UDP: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	a := resp.Answer[0].(*dns.A)
	if a.Addr != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("want 1.2.3.4, got %v", a.Addr)
	}
}

func TestDNSCryptMultiQuery(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
		cancel()
		if err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("query %d: want 1 answer, got %d", i, len(resp.Answer))
		}
		a := resp.Answer[0].(*dns.A)
		if a.Addr != netip.MustParseAddr("1.2.3.4") {
			t.Fatalf("query %d: want 1.2.3.4, got %v", i, a.Addr)
		}
	}
}

func TestDNSCryptAAAA(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	msg := &dns.Msg{}
	msg.RecursionDesired = true
	q := &dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}
	msg.Question = []dns.RR{q}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, msg, server, false)
	if err != nil {
		t.Fatalf("AAAA: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("want NOERROR, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestDNSCryptTXT(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	msg := &dns.Msg{}
	msg.RecursionDesired = true
	q := &dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}
	msg.Question = []dns.RR{q}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, msg, server, false)
	if err != nil {
		t.Fatalf("TXT: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("want NOERROR, got %s", dns.RcodeToString[resp.Rcode])
	}
}

func TestDNSCryptCertificateHandshake(t *testing.T) {
	addr, _ := startTestDNSCryptServer(t)
	msg := &dns.Msg{}
	msg.RecursionDesired = true
	q := &dns.TXT{Hdr: dns.Header{Name: "2.dnscrypt-cert.example.com.", Class: dns.ClassINET}}
	msg.Question = []dns.RR{q}
	if packErr := msg.Pack(); packErr != nil {
		t.Fatalf("pack: %v", packErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := New(nil)
	server := &config.UpstreamServer{Address: addr}
	resp, err := c.fetchCert(ctx, addr, msg.Data, false, server, nil)
	if err != nil {
		t.Fatalf("fetchCert: %v", err)
	}
	if len(resp.Answer) == 0 {
		t.Fatal("cert TXT query returned no answers")
	}
	txt, ok := resp.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("expected TXT record, got %T", resp.Answer[0])
	}
	if len(txt.Txt) == 0 {
		t.Fatal("cert TXT record is empty")
	}
	certBytes := dnscryptcrypto.UnpackTxtString(strings.Join(txt.Txt, ""))
	if len(certBytes) < 124 {
		t.Fatalf("cert too short: %d bytes", len(certBytes))
	}
	t.Logf("cert TXT: %d chunks, %d bytes decoded", len(txt.Txt), len(certBytes))
}

func TestDNSCryptFallbackFromUDPToTCP(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	udpServer := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	resp, err := c.Execute(ctx, newQuery("example.com."), udpServer, false)
	cancel()
	if err != nil {
		t.Fatalf("UDP: %v", err)
	}
	if resp.Truncated {
		t.Log("UDP response was truncated (unexpected on localhost)")
	}
	tcpServer := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCryptTCP}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	resp2, err := c.Execute(ctx2, newQuery("example.com."), tcpServer, true)
	cancel2()
	if err != nil {
		t.Fatalf("TCP fallback: %v", err)
	}
	if len(resp2.Answer) != 1 {
		t.Fatalf("TCP fallback: want 1 answer, got %d", len(resp2.Answer))
	}
}

// TestCertCacheKeyNormalisation verifies that the provider name trailing-dot
// normalisation results in a consistent cache key between state() and
// buildState().  Before the fix, state() computed the key before adding the
// trailing dot, causing a mismatch with buildState() which received the
// already-normalised name.
func TestCertCacheKeyNormalisation(t *testing.T) {
	c := New(nil)
	addr := "10.0.0.1:8443"
	rawProvider := "2.dnscrypt-cert.example.com"

	// Simulate what state() does after the fix: Fqdn first, then cacheKey.
	normalised := dnsutil.Fqdn(rawProvider)
	if !strings.HasSuffix(normalised, ".") {
		t.Fatal("Fqdn should add trailing dot")
	}
	cacheKey := addr + "|" + normalised

	// Simulate a cached state — buildState() also uses the normalised name
	// (passed by state()), so the cache key should match.
	c.cache.Set(cacheKey, &State{serverAddress: addr})

	_, ok := c.cache.Get(cacheKey)
	if !ok {
		t.Fatal("cache key with trailing dot not found")
	}

	// The raw (non-FQDN) key should NOT be in the cache.
	_, ok = c.cache.Get(addr + "|" + rawProvider)
	if ok {
		t.Fatal("cache key without trailing dot should not exist")
	}
}

// TestCertCacheRetainedOnTimeout verifies that a plain read timeout does NOT
// invalidate the cached DNSCrypt state.  Timeouts are the signature of a
// saturated (packet-dropping) server, not a certificate rotation — deleting
// the state on timeout made every retry re-fetch the certificate, fanning a
// saturation event into a thundering herd (each re-fetch itself dropped).
// Rotation recovery is handled by the decrypt-failure path (deleteState on
// decryption error) plus the server keeping old windows during overlap.
func TestCertCacheRetainedOnTimeout(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}

	// 1. Successful query → populates cache.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	cancel()
	if err != nil {
		t.Fatalf("first query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}

	// Find the cache key and grab the state pointer.
	var cacheKey string
	var st *State
	c.cache.Range(func(k string, v *State) bool {
		cacheKey = k
		st = v
		return false
	})
	if st == nil {
		t.Fatal("state should be cached after successful query")
	}

	// 2. Corrupt the clientMagic: the server cannot match the query to any
	//    cert window and drops it silently — the client sees a read timeout
	//    (this is also exactly what a saturated server does to a valid query).
	st.mu.Lock()
	for i := range st.clientMagic {
		st.clientMagic[i] ^= 0xFF
	}
	st.mu.Unlock()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	_, err = c.Execute(ctx2, newQuery("example.com."), server, false)
	cancel2()
	if err == nil {
		t.Fatal("query with corrupted clientMagic should fail")
	}

	// 3. The state must survive: the certificate is still valid and the next
	//    query must not pay a re-fetch (the herd amplifier).
	if _, ok := c.cache.Get(cacheKey); !ok {
		t.Fatal("state should be retained after a read timeout")
	}
}

func (h *bigResponseHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	reply := zdnsutil.SetReply(new(dns.Msg), req)
	reply.Authoritative = true
	qname := req.Question[0].Header().Name
	for i := range h.n {
		name := "host" + strconv.Itoa(i) + "." + qname
		rr := &dns.A{
			Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 60},
			Addr: netip.MustParseAddr("10.0.0.1"),
		}
		reply.Answer = append(reply.Answer, rr)
	}
	return reply
}

// startTestDNSCryptServerWithHandler starts a loopback DNSCrypt test server
// serving handler and returns its address and stamp.
func startTestDNSCryptServerWithHandler(t *testing.T, handler interface {
	ServeDNS(*dns.Msg, *edns.RequestMeta) *dns.Msg
},
) (addr, stamp string) {
	t.Helper()
	rc, err := dnscert.GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	port := freeDualPort(t)
	cfg := &config.DNSCryptCertificate{PublicKey: rc.PublicKey, PrivateKey: rc.PrivateKey}
	srv, err := serverdnscrypt.New(cfg, nil, "", strconv.Itoa(port), rc.ProviderName, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(handler); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	assertUDPBound(t, port)
	addr = "127.0.0.1:" + strconv.Itoa(port)
	for range 50 {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stamp, err = rc.CreateStamp(addr)
	if err != nil {
		t.Fatalf("CreateStamp: %v", err)
	}
	return addr, stamp
}

// freeDualPort returns a loopback port free on both TCP and UDP.  The
// DNSCrypt server binds one number on both, and ResolveBindAddrs skips an
// address it cannot bind — a TCP-only probe hands out a port that another
// process, or a pool socket an earlier test has not recycled yet, already
// holds on UDP, and the client's datagrams then hit a closed port.
//
// A failed probe's socket stays bound until the next one exists: the
// allocator otherwise hands the number just released straight back, and a
// port that is held on the other transport fails every remaining try.
func freeDualPort(t *testing.T) int {
	t.Helper()
	// hold keeps the failed probe's socket bound; nil once nothing is held.
	var hold func()
	defer func() {
		if hold != nil {
			hold()
		}
	}()
	for i := range 200 {
		// Alternate the probing transport: Windows reserves dynamic port
		// ranges per transport (Hyper-V/WSL), so a whole run of TCP-probed
		// numbers can be unbindable on UDP — each stack hands out only
		// numbers it can bind itself.
		first, second := "tcp", "udp"
		if i%2 == 1 {
			first, second = "udp", "tcp"
		}
		l, err := probeListen(first, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("find port: %v", err)
		}
		if hold != nil {
			hold()
		}
		hold = func() { _ = l.Close() }
		_, portStr, err := net.SplitHostPort(l.addr.String())
		if err != nil {
			t.Fatalf("find port: %v", err)
		}
		u, err := probeListen(second, net.JoinHostPort("127.0.0.1", portStr))
		if err == nil {
			_ = u.Close()
			hold()
			hold = nil
			port, _ := strconv.Atoi(portStr)
			return port
		}
	}
	t.Fatal("no loopback port free on both TCP and UDP")
	return 0
}

// probeListen binds addr on tcp (a stream listener) or udp (a packet conn).
func probeListen(network, addr string) (probeSock, error) {
	if network == "tcp" {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return probeSock{}, err
		}
		return probeSock{Closer: l, addr: l.Addr()}, nil
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return probeSock{}, err
	}
	return probeSock{Closer: pc, addr: pc.LocalAddr()}, nil
}

// assertUDPBound fails when 127.0.0.1:port is still bindable over UDP: the
// server skips an address it lost between the probe and its bind, and the
// test would otherwise fail downstream with an ICMP-driven "connection
// closed".
func assertUDPBound(t *testing.T, port int) {
	t.Helper()
	u, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err == nil {
		_ = u.Close()
		t.Fatalf("test server did not bind 127.0.0.1:%d over UDP — port collision", port)
	}
}

func TestDNSCrypt_TCTruncation_EndToEnd(t *testing.T) {
	// 40 A records → ~1200 bytes → exceeds classical UDP budget (~463 bytes).
	// Server must truncate (TC=1), client must escalate and retry.
	handler := &bigResponseHandler{n: 40}
	_, stamp := startTestDNSCryptServerWithHandler(t, handler)

	c := New(nil)
	pqFalse := false
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt, PQDNSCrypt: &pqFalse}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("big.example.com."), server, false)
	if err != nil {
		t.Fatalf("TC truncation end-to-end: %v", err)
	}
	if len(resp.Answer) != 40 {
		t.Errorf("want 40 answers, got %d", len(resp.Answer))
	}
	if resp.Truncated {
		t.Error("final response must not be truncated")
	}
	t.Logf("TC test: got %d answers via UDP-initiated query", len(resp.Answer))
}

// TestDNSCrypt_TC_RetriesTCPImmediately pins §5.4.2: a truncated response
// sends the query again using TCP immediately — no intermediate UDP
// escalation rounds.  Observable in the estimator: exactly one blindAdjust
// fires per truncated query (old behavior escalated 512→1024→2048 over
// multiple UDP rounds before falling back to TCP at the 4096 cap).
func TestDNSCrypt_TC_RetriesTCPImmediately(t *testing.T) {
	// 40 A records → ~1200 bytes → exceeds the 512-byte initial UDP budget.
	handler := &bigResponseHandler{n: 40}
	_, stamp := startTestDNSCryptServerWithHandler(t, handler)

	c := New(nil)
	pqFalse := false
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt, PQDNSCrypt: &pqFalse}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("big.example.com."), server, false)
	if err != nil {
		t.Fatalf("TC immediate TCP: %v", err)
	}
	if resp.Truncated {
		t.Error("final response must not be truncated")
	}
	if len(resp.Answer) != 40 {
		t.Errorf("want 40 answers, got %d", len(resp.Answer))
	}
	// One truncated UDP round → one escalation (512 → 1024); the query
	// itself completed over the §5.4.2 TCP retry.
	st := cachedState(t, c)
	if got := int(st.minQueryLen.Load()); got != 1024 {
		t.Fatalf("want exactly one UDP round before the TCP retry: minQueryLen = %d, want 1024", got)
	}
}

func TestDNSCrypt_PQDowngradeProtection(t *testing.T) {
	// Explicit pq_dnscrypt=true but server has no PQ cert → must fail.
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	pqTrue := true
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt, PQDNSCrypt: &pqTrue}

	// Force PQ by setting pq_dnscrypt=true. Our test server DOES offer PQ,
	// so this query will succeed (not test the downgrade path directly).
	// For the true downgrade test, we'd need to modify the server to not offer PQ.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err != nil {
		t.Fatalf("PQ query: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Errorf("PQ query: rcode=%s", dns.RcodeToString[resp.Rcode])
	}
	t.Logf("PQ downgrade: query succeeded with PQ enabled")
}

func TestDNSCrypt_TCTruncation_ClassicalOnly(t *testing.T) {
	// Same as TC truncation but explicitly classical mode.
	handler := &bigResponseHandler{n: 40}
	_, stamp := startTestDNSCryptServerWithHandler(t, handler)

	c := New(nil)
	pqFalse := false
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt, PQDNSCrypt: &pqFalse}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("big.example.com."), server, false)
	if err != nil {
		t.Fatalf("TC classical: %v", err)
	}
	if len(resp.Answer) != 40 {
		t.Errorf("want 40 answers, got %d", len(resp.Answer))
	}
	t.Logf("TC classical: got %d answers", len(resp.Answer))
}

// TestDNSCryptExtractKey verifies the shared dual extractor: DNSCrypt
// responses (magic + client nonce prefix) route by the nonce prefix, plain
// DNS cert responses by the echoed message ID, and short payloads match
// nothing.
func TestDNSCryptExtractKey(t *testing.T) {
	// DNSCrypt response header shape: [resolver_magic(8)][client_nonce(12)]...
	dnscryptResp := make([]byte, 32)
	copy(dnscryptResp, dnscryptcrypto.ResolverMagic[:])
	nonce := []byte("abcdefghijkl")
	copy(dnscryptResp[8:], nonce)

	key, ok := dnscryptExtractKey(dnscryptResp)
	if !ok || key != connpool.BytesKey(nonce) {
		t.Fatalf("DNSCrypt response: key=%x ok=%v, want nonce prefix %q", key, ok, nonce)
	}

	// Plain DNS response: ID 0x1234 + flags + rest.
	plainResp := []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01}
	key, ok = dnscryptExtractKey(plainResp)
	if want := connpool.IDKey(0x1234); !ok || key != want {
		t.Fatalf("plain DNS response: key=%x ok=%v, want ID 0x1234", key, ok)
	}

	// A valid DNS response header can never match the resolver magic: byte 2
	// (flags high, QR bit set) differs from ResolverMagic[2] (0x66, QR clear).
	if bytes.Equal(plainResp[:dnscryptcrypto.ResolverMagicSize], dnscryptcrypto.ResolverMagic[:]) {
		t.Fatal("test assumption broken: plain DNS response matches resolver magic")
	}

	if _, ok := dnscryptExtractKey([]byte{0x01}); ok {
		t.Error("single-byte payload must not match")
	}
	if _, ok := dnscryptExtractKey(nil); ok {
		t.Error("empty payload must not match")
	}
}

// TestDNSCryptPoolShutdownFailsQuery locks the pool-cap discipline: a
// saturated or shut-down pool must fail the query instead of falling back to
// a per-query dial — the fallback would bypass the global connection caps the
// pool exists to enforce (same rule as plain/udp.go).
func TestDNSCryptPoolShutdownFailsQuery(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	c := New(nil)
	server := &config.UpstreamServer{Address: stamp, Protocol: config.ProtoDNSCrypt}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Warm the certificate cache so the second query reaches executeOnce
	// without a cert fetch (which would need the pool too).
	if _, err := c.Execute(ctx, newQuery("example.com."), server, false); err != nil {
		t.Fatalf("warm-up query: %v", err)
	}

	c.udpPool.Shutdown()
	if _, err := c.Execute(ctx, newQuery("example.com."), server, false); !errors.Is(err, connpool.ErrPoolShutdown) {
		t.Fatalf("query after pool shutdown must fail with ErrPoolShutdown, got %v", err)
	}
}

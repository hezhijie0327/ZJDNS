// Inbound mTLS × QUIC 0-RTT (RFC 8446 §8, RFC 9001 §4.6/§9.2): the client
// certificate arrives in the client's second flight, while 0-RTT application
// data rides the ClientHello — a listener that serves streams before the
// handshake completes would process (and cache) queries from a peer whose
// certificate has not been verified, or has failed verification.  The red
// proof: an attacker replaying a stolen 0-RTT ticket (on-path sniff of the
// ClientHello, RFC 8446 §8.1) sends a DoQ query in 0-RTT and never completes
// the handshake (no private key); the query must never reach the handler.
// The green companion: a LEGITIMATE 0-RTT client is served after the
// handshake completes and carries the certificate identity.

package tls

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	stdtls "crypto/tls"
	"github.com/quic-go/quic-go"
	zdnsutil "zjdns/internal/dnsutil"
)

// mtlsCountHandler records every served query under a lock — the 0-RTT
// race assertions read counts the accept loop writes concurrently.
type mtlsCountHandler struct {
	mu     sync.Mutex
	count  int
	name   string
	unauth int // queries served with an empty ClientName — the pre-auth signature
}

func (h *mtlsCountHandler) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	h.mu.Lock()
	h.count++
	h.name = meta.ClientName
	if meta.ClientName == "" {
		h.unauth++
	}
	h.mu.Unlock()
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

func (h *mtlsCountHandler) served() (count int, lastName string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count, h.name
}

func (h *mtlsCountHandler) reset() {
	h.mu.Lock()
	h.count = 0
	h.name = ""
	h.unauth = 0
	h.mu.Unlock()
}

func (h *mtlsCountHandler) unauthenticated() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.unauth
}

// startMTLSDoQServer starts the DoQ listener with mTLS armed.
func startMTLSDoQServer(t *testing.T, fx *mtlsFixture, domain string, h *mtlsCountHandler) string {
	t.Helper()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("grab free port: %v", err)
	}
	port := strconv.Itoa(ln.LocalAddr().(*net.UDPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("close port probe: %v", err)
	}
	srv, err := New(h, &Config{
		QUICPort:     port,
		SelfSigned:   true,
		Domain:       domain,
		ClientCAFile: fx.caFile,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.startDOQServer(); err != nil {
		t.Fatalf("start DoQ server: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	return "127.0.0.1:" + port
}

// doqQuery writes one RFC 9250 §4.2.1 length-prefixed query on a fresh
// stream and waits for the response (best effort: the 0-RTT attacker
// exchange deliberately fails mid-handshake).
func doqQuery(t *testing.T, conn *quic.Conn, qname string) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), qname+".example.org.", dns.TypeA)
	q.ID = 0 // RFC 9250 §4.2.1: the DoQ Message ID MUST be 0
	if err := q.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	wire := q.Data[dns.MsgPrefixSize:]
	prefixed := make([]byte, 2+len(wire))
	prefixed[0], prefixed[1] = byte(len(wire)>>8), byte(len(wire)) //nolint:gosec // G115: DNS messages are capped well below 64KiB
	copy(prefixed[2:], wire)
	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(prefixed); err != nil {
		t.Fatalf("write query: %v", err)
	}
	_ = stream.Close()
	prefix := make([]byte, 2)
	if _, err := io.ReadFull(stream, prefix); err != nil {
		t.Fatalf("read response prefix: %v", err)
	}
	n := int(prefix[0])<<8 | int(prefix[1])
	if _, err := io.ReadFull(stream, make([]byte, n)); err != nil {
		t.Fatalf("read response: %v", err)
	}
}

// doqQueryBestEffort fires the query without asserting any exchange step —
// the attacker's connection dies mid-handshake by design.
func doqQueryBestEffort(conn *quic.Conn, qname string) {
	q := dnsutil.SetQuestion(new(dns.Msg), qname+".example.org.", dns.TypeA)
	q.ID = 0 // RFC 9250 §4.2.1: the DoQ Message ID MUST be 0
	if err := q.Pack(); err != nil {
		return
	}
	wire := q.Data[dns.MsgPrefixSize:]
	prefixed := make([]byte, 2+len(wire))
	prefixed[0], prefixed[1] = byte(len(wire)>>8), byte(len(wire)) //nolint:gosec // G115: DNS messages are capped well below 64KiB
	copy(prefixed[2:], wire)
	stream, err := conn.OpenStream()
	if err != nil {
		return
	}
	_, _ = stream.Write(prefixed)
	_ = stream.Close()
	prefix := make([]byte, 2)
	_, _ = io.ReadFull(stream, prefix)
}

func mtlsDoQRig(t *testing.T) (*mtlsFixture, string, *mtlsCountHandler) {
	t.Helper()
	const domain = "dns.example.org"
	fx := mintMTLSFixture(t, domain, "alice")
	h := &mtlsCountHandler{}
	addr := startMTLSDoQServer(t, fx, domain, h)
	return fx, addr, h
}

// seedTicket runs one full DoQ exchange with the certificate-carrying client
// so the shared session cache holds a 0-RTT-capable ticket — the material an
// on-path attacker sniffs (RFC 8446 §8.1).
func seedTicket(t *testing.T, addr, domain string, cert *stdtls.Certificate, cache stdtls.ClientSessionCache, h *mtlsCountHandler) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client UDP socket: %v", err)
	}
	defer func() { _ = udp.Close() }()
	conn, err := quic.Dial(ctx, udp, mustUDPAddr(t, addr), &stdtls.Config{ //nolint:gosec // self-signed test server
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
		ServerName:         domain,
		MinVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{"doq"}, // RFC 9250 §4.3.1
		Certificates:       []stdtls.Certificate{*cert},
		ClientSessionCache: cache,
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("seed handshake: %v", err)
	}
	doqQuery(t, conn, "seed")
	if n, _ := h.served(); n < 1 {
		t.Fatalf("seed query not served (count=%d)", n)
	}
	// NewSessionTicket arrives in 1-RTT after the handshake — a second
	// exchange gives the client time to have received and cached it.
	doqQuery(t, conn, "seed2")
	_ = conn.CloseWithError(0, "")
}

func mustUDPAddr(t *testing.T, addr string) *net.UDPAddr {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatalf("resolve %s: %v", addr, err)
	}
	return ua
}

// TestMTLSDoQZeroRTTRejectedWhenArmed: application data that rides 0-RTT
// must never reach the handler while client authentication is armed.  0-RTT
// data rides the ClientHello (RFC 8446 §4.2.10) while the client certificate
// arrives in the client's second flight, and the server cannot distinguish a
// replayed 0-RTT ciphertext (RFC 8446 §8.1 — the ticket is sniffable) from
// the owner's genuine early data — the only fail-closed policy is to reject
// 0-RTT outright (Allow0RTT=false, RFC 9001 §4.6.2).  Red form (0-RTT
// accepted): the pre-auth query is served before the handshake completes.
// The client here is legitimate — the server-side decision is identical for
// a replayed ciphertext, which is why the gate must exist.
func TestMTLSDoQZeroRTTRejectedWhenArmed(t *testing.T) {
	fx, addr, h := mtlsDoQRig(t)
	cache := stdtls.NewLRUClientSessionCache(16)
	seedTicket(t, addr, "dns.example.org", &fx.clientCert, cache, h)

	if n, _ := h.served(); n != 2 {
		t.Fatalf("seed phase served %d queries, want 2", n)
	}

	// The client DELAYS its certificate flight: GetClientCertificate sleeps
	// before returning the identity, so an early-accepting server would hold
	// 0-RTT application data with the handshake incomplete for the whole
	// window — and would serve the query inside it (pre-auth, ClientName "").
	cert := fx.clientCert
	tlsCfg := &stdtls.Config{ //nolint:gosec // self-signed test server
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
		ServerName:         "dns.example.org",
		MinVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{"doq"}, // RFC 9250 §4.3.1
		ClientSessionCache: cache,
		GetClientCertificate: func(*stdtls.CertificateRequestInfo) (*stdtls.Certificate, error) {
			time.Sleep(500 * time.Millisecond) // widen the pre-auth window
			t.Logf("%s cert flight delivered", time.Now().Format("15:04:05.000"))
			return &cert, nil
		},
	}

	// quic-go's DialEarly returns as soon as the LOCAL ticket restoration
	// completes (connection.go closes earlyConnReady on
	// EventRestoredTransportParameters — no server response needed), so this
	// always hands out an early conn, armed listener or not.  What differs
	// is the server side: an armed listener refuses the early data outright
	// (Allow0RTT=false) and waits for the certificate flight before serving
	// — a 0-RTT-accepting listener (the mutation) would serve the query
	// inside the delayed-flight window with an EMPTY identity.
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client UDP socket: %v", err)
	}
	defer func() { _ = udp.Close() }()
	earlyConn, err := quic.DialEarly(context.Background(), udp, mustUDPAddr(t, addr), tlsCfg, &quic.Config{})
	if err != nil {
		t.Fatalf("DialEarly: %v", err)
	}
	// Fire the query in 0-RTT — inside the delayed-flight window, before
	// the certificate flight can possibly have been verified.
	doqQueryBestEffort(earlyConn, "early")
	time.Sleep(200 * time.Millisecond)
	_ = earlyConn.CloseWithError(0, "")
	time.Sleep(600 * time.Millisecond) // the delayed flight lands; let the server settle
	if unauth := h.unauthenticated(); unauth > 0 {
		t.Fatalf("%d query(s) served with an empty ClientName — they reached the handler before the client certificate was verified", unauth)
	}
}

// TestMTLSDoQZeroRTTLegitClientCarriesCertIdentity: with client
// authentication armed the listener rejects 0-RTT (Allow0RTT=false) — a
// legitimate early client transitions through NextConnection and its query
// lands AFTER the certificate is verified, carrying the certificate identity,
// never the empty pre-auth state.
func TestMTLSDoQZeroRTTLegitClientCarriesCertIdentity(t *testing.T) {
	fx, addr, h := mtlsDoQRig(t)
	cache := stdtls.NewLRUClientSessionCache(16)
	seedTicket(t, addr, "dns.example.org", &fx.clientCert, cache, h)
	h.reset()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client UDP socket: %v", err)
	}
	defer func() { _ = udp.Close() }()
	conn, err := quic.DialEarly(ctx, udp, mustUDPAddr(t, addr), &stdtls.Config{ //nolint:gosec // self-signed test server
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
		ServerName:         "dns.example.org",
		MinVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{"doq"}, // RFC 9250 §4.3.1
		Certificates:       []stdtls.Certificate{fx.clientCert},
		ClientSessionCache: cache,
	}, &quic.Config{})
	if err != nil {
		t.Fatalf("legitimate DialEarly: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	// The server rejects 0-RTT (early_data absent from EncryptedExtensions):
	// the query must ride the 1-RTT connection (quic-go NextConnection
	// contract) — where the verified chain backs the identity.
	conn1RTT, err := conn.NextConnection(ctx)
	if err != nil {
		t.Fatalf("NextConnection after 0-RTT rejection: %v", err)
	}
	doqQuery(t, conn1RTT, "alice")

	if n, _ := h.served(); n != 1 {
		t.Fatalf("legitimate 0-RTT query served %d times, want 1", n)
	}
	if _, name := h.served(); name != "alice" {
		t.Fatalf("0-RTT query ClientName = %q, want %q (certificate identity)", name, "alice")
	}
}

// TestMTLSDoQZeroRTTDisallowedWhenArmed pins the Allow0RTT gate at the
// quic.Config level (armed listeners reject 0-RTT outright — RFC 8446 §8:
// 0-RTT data cannot be replay-protected, and the replayed ticket carries the
// original client's verified-chain state).
func TestMTLSDoQZeroRTTDisallowedWhenArmed(t *testing.T) {
	// The wiring, not just the builder: an armed server must reject 0-RTT on
	// both inbound QUIC families.
	fx, _, _ := mtlsDoQRig(t)
	_ = fx
	armed := &Server{cfg: &Config{ClientCAFile: "/tmp/armed.pem"}}
	if armed.inboundQUICConfig(time.Second).Allow0RTT {
		t.Fatal("armed inboundQUICConfig().Allow0RTT = true, want false")
	}
	if armed.inboundH3QUICConfig(time.Second).Allow0RTT {
		t.Fatal("armed inboundH3QUICConfig().Allow0RTT = true, want false")
	}
	unarmed := &Server{cfg: &Config{}}
	if !unarmed.inboundQUICConfig(time.Second).Allow0RTT {
		t.Fatal("unarmed inboundQUICConfig().Allow0RTT = false, want true")
	}
	if !unarmed.inboundH3QUICConfig(time.Second).Allow0RTT {
		t.Fatal("unarmed inboundH3QUICConfig().Allow0RTT = false, want true")
	}
	if doqQUICConfig(time.Second, true).Allow0RTT != true {
		t.Fatal("doqQUICConfig(allow0RTT=true).Allow0RTT = false")
	}
	if h3QUICConfig(time.Second, false).Allow0RTT != false {
		t.Fatal("h3QUICConfig(allow0RTT=false).Allow0RTT = true")
	}
}

// TestMTLSDoQHandshakeFailureNeverMarksRetryWhitelist: the Retry whitelist
// (RFC 9000 §8.1.1) marks addresses that have demonstrably completed a
// handshake — EarlyListener.Accept hands over 0-RTT connections BEFORE that,
// so a never-completing replay must not launder its source address into the
// whitelist and skip the Retry for the next connection.
func TestMTLSDoQHandshakeFailureNeverMarksRetryWhitelist(t *testing.T) {
	const domain = "dns.example.org"
	fx := mintMTLSFixture(t, domain, "alice")
	h := &mtlsCountHandler{}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("grab free port: %v", err)
	}
	port := strconv.Itoa(ln.LocalAddr().(*net.UDPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("close port probe: %v", err)
	}
	srv, err := New(h, &Config{
		QUICPort:     port,
		SelfSigned:   true,
		Domain:       domain,
		ClientCAFile: fx.caFile,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Bind the SAME port the Config advertises — the client dials it.
	udpConn, err := net.ListenUDP("udp", mustUDPAddr(t, "127.0.0.1:"+port))
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	t.Cleanup(func() { _ = udpConn.Close(); _ = srv.Shutdown() })
	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)
	transport := &quic.Transport{
		Conn:                udpConn,
		VerifySourceAddress: makeAddrValidator(addrCache),
	}
	t.Cleanup(func() { _ = transport.Close() })
	quicTLSConfig := srv.QUICTLSConfig().Clone()
	quicTLSConfig.NextProtos = config.NextProtoDOQ
	listener, err := transport.ListenEarly(quicTLSConfig, doqQUICConfig(config.DefaultQUICServerIdleTimeout, false))
	if err != nil {
		t.Fatalf("listen early: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	srv.groups.quic.Go(func() error {
		defer zdnsutil.HandlePanic("DoQ server")
		srv.handleDOQConnections(listener, addrCache)
		return nil
	})

	// A client with NO certificate: the armed listener aborts its handshake
	// with certificate_required — address ownership is never proven.  (A
	// seeded 0-RTT client would legitimately mark the loopback address via
	// its own completed handshake, so the replay shape must use a fresh
	// client that fails; the accept-time mark could not tell the two apart.)
	noCert := &stdtls.Config{ //nolint:gosec // self-signed test server
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
		ServerName:         domain,
		MinVersion:         stdtls.VersionTLS13,
		NextProtos:         []string{"doq"},
	}
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancelDial()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("client UDP socket: %v", err)
	}
	defer func() { _ = udp.Close() }()
	conn, err := quic.Dial(dialCtx, udp, mustUDPAddr(t, "127.0.0.1:"+port), noCert, &quic.Config{})
	if err == nil {
		_ = conn.CloseWithError(0, "")
	}
	time.Sleep(500 * time.Millisecond) // let the accept loop and the handshake settle

	if _, marked := addrCache.Get("127.0.0.1"); marked {
		t.Fatal("handshake-failure connection marked its address into the Retry whitelist — RFC 9000 §8.1.1 ownership was never proven")
	}
}

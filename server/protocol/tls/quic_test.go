package tls

import (
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/doq"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/quic-go/quic-go"
)

// doqEchoHandler answers every query with an empty NOERROR reply.
type doqEchoHandler struct{}

// doqSlowCountingHandler blocks for delay before answering and counts the
// invocations — the slow "upstream resolution" a cancelling client abandons.
type doqSlowCountingHandler struct {
	calls atomic.Int64
	delay time.Duration
}

// doqOversizedHandler answers with a response above the 64 KiB DoQ ceiling.
// The dns fork's Pack saturates at MaxMsgSize, so the oversized wire is
// composed by hand — pack the reply, then extend Data past the ceiling; the
// server's size gate fires before the wire ever reaches the client.
type doqOversizedHandler struct{}

func (doqOversizedHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	resp := zdnsutil.SetReply(new(dns.Msg), req)
	if err := resp.Pack(); err != nil {
		panic(err) // test data error: the base reply packs fine
	}
	data := make([]byte, zdnsutil.DNSFramePrefixLen+65535+16)
	copy(data, resp.Data)
	resp.Data = data
	return resp
}

func (doqEchoHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	return zdnsutil.SetReply(new(dns.Msg), req)
}

func (h *doqSlowCountingHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	h.calls.Add(1)
	time.Sleep(h.delay)
	return zdnsutil.SetReply(new(dns.Msg), req)
}

// TestDOQZombieConnectionDoesNotPinAdmission pins the admission
// property: a zombie DoQ client — handshake complete, then silently vanished
// without ever ACKing the server's CONNECTION_CLOSE — must not hold its
// quicConnSem admission slot beyond the serving loop's exit.  The handler
// now closes with fire-and-forget (quic-go's transport-owned drain finishes
// on its own) instead of waiting out the drain while holding the slot;
// ~13 slot-pinning handshakes/s would otherwise exhaust the 128-slot cap
// and lock out every later DoQ/DoH3 connection.  Note: on loopback the
// drain timer is only ~3x PTO (milliseconds), so this asserts the
// structural slot lifecycle (acquired at admission, released at handler
// exit) rather than a multi-second timing difference.
func TestDOQZombieConnectionDoesNotPinAdmission(t *testing.T) {
	s, err := New(rfc8998TestHandler{}, &Config{SelfSigned: true, Domain: "doq.test"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer func() { _ = udpConn.Close() }()

	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)
	transport := &quic.Transport{
		Conn:                udpConn,
		VerifySourceAddress: makeAddrValidator(addrCache),
	}
	defer func() { _ = transport.Close() }()

	quicTLSConfig := s.QUICTLSConfig().Clone()
	quicTLSConfig.NextProtos = config.NextProtoDOQ
	listener, err := transport.ListenEarly(quicTLSConfig, &quic.Config{
		MaxIdleTimeout: config.DefaultQUICServerIdleTimeout,
	})
	if err != nil {
		t.Fatalf("listen early: %v", err)
	}
	defer func() { _ = listener.Close() }()

	s.groups.quic.Go(func() error {
		defer zdnsutil.HandlePanic("DoQ server")
		s.handleDOQConnections(listener, addrCache)
		return nil
	})

	// Zombie client: completes the QUIC handshake, then vanishes by closing
	// the raw UDP socket underneath quic-go — no CONNECTION_CLOSE is ever
	// sent or ACKed.
	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client UDP: %v", err)
	}
	cliTr := &quic.Transport{Conn: cliUDP}
	conn, err := cliTr.Dial(context.Background(), listener.Addr(), &stdtls.Config{
		NextProtos:         config.NextProtoDOQ,
		InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
		MinVersion:         stdtls.VersionTLS13,
	}, &quic.Config{MaxIdleTimeout: config.DefaultQUICServerIdleTimeout})
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	select {
	case <-conn.HandshakeComplete():
	case <-time.After(5 * time.Second):
		t.Fatal("client handshake timeout")
	}

	// Admission: the accepted zombie holds exactly one sem slot.
	deadline := time.Now().Add(2 * time.Second)
	for len(s.quicConnSem) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(s.quicConnSem); got != 1 {
		t.Fatalf("admission slots held after handshake = %d, want 1", got)
	}
	_ = cliUDP.Close() // vanish silently

	// Shutdown: the handler's deferred CloseWithError goes into the void; the
	// goroutine (and its quicConnSem slot) must be released without waiting
	// for a drain that will never be ACKed.
	s.cancel(nil)
	done := make(chan struct{})
	go func() {
		_ = s.groups.quic.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DoQ handler still running 5s after shutdown — graceful-close drain pins the admission slot")
	}
	if got := len(s.quicConnSem); got != 0 {
		t.Errorf("admission slots still held after handler exit = %d, want 0", got)
	}
}

// startDOQTestServer serves one loopback DoQ listener through the
// production handleDOQConnections path and returns the listener address.
func startDOQTestServer(t *testing.T, handler edns.DNSHandler) *net.UDPAddr {
	t.Helper()
	s, err := New(handler, &Config{SelfSigned: true, Domain: "doq.test"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}

	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)
	transport := &quic.Transport{
		Conn:                udpConn,
		VerifySourceAddress: makeAddrValidator(addrCache),
	}

	quicTLSConfig := s.QUICTLSConfig().Clone()
	quicTLSConfig.NextProtos = config.NextProtoDOQ
	listener, err := transport.ListenEarly(quicTLSConfig, &quic.Config{
		MaxIdleTimeout: config.DefaultQUICServerIdleTimeout,
		Allow0RTT:      true,
	})
	if err != nil {
		t.Fatalf("listen early: %v", err)
	}

	s.groups.quic.Go(func() error {
		defer zdnsutil.HandlePanic("DoQ server")
		s.handleDOQConnections(listener, addrCache)
		return nil
	})
	t.Cleanup(func() {
		s.cancel(nil)
		_ = listener.Close()
		_ = transport.Close()
		_ = udpConn.Close()
	})
	return listener.Addr().(*net.UDPAddr)
}

// dialDOQ connects a raw quic-go client to the test server.
func dialDOQ(t *testing.T, addr *net.UDPAddr, tlsCfg *stdtls.Config, early bool) (*quic.Transport, *quic.Conn) {
	t.Helper()
	cliUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client UDP: %v", err)
	}
	t.Cleanup(func() { _ = cliUDP.Close() })
	cliTr := &quic.Transport{Conn: cliUDP}
	t.Cleanup(func() { _ = cliTr.Close() })

	cfg := &quic.Config{MaxIdleTimeout: config.DefaultQUICServerIdleTimeout}
	var conn *quic.Conn
	if early {
		conn, err = cliTr.DialEarly(context.Background(), addr, tlsCfg, cfg)
	} else {
		conn, err = cliTr.Dial(context.Background(), addr, tlsCfg, cfg)
	}
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.CloseWithError(doq.QUICCodeNoError, "") })
	select {
	case <-conn.HandshakeComplete():
	case <-time.After(5 * time.Second):
		t.Fatal("client handshake timeout")
	}
	return cliTr, conn
}

// doqTLSConfig builds the client TLS config shared by the DoQ tests.
func doqTLSConfig(cache stdtls.ClientSessionCache) *stdtls.Config {
	return &stdtls.Config{
		NextProtos:         config.NextProtoDOQ,
		InsecureSkipVerify: true, //nolint:gosec // self-signed test certificate
		MinVersion:         stdtls.VersionTLS13,
		ClientSessionCache: cache,
	}
}

// doqQueryFrame builds the RFC 9250 frame for a standard A query.
func doqQueryFrame(t *testing.T, id uint16, opcode uint8) []byte {
	t.Helper()
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	msg.ID = id
	msg.Opcode = opcode
	if err := msg.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return msg.Data
}

// doqReadResponse reads one framed response and unpacks it.
func doqReadResponse(t *testing.T, stream *quic.Stream) *dns.Msg {
	t.Helper()
	var prefix [2]byte
	if _, err := io.ReadFull(stream, prefix[:]); err != nil {
		t.Fatalf("read response length: %v", err)
	}
	frame := make([]byte, 2+int(binary.BigEndian.Uint16(prefix[:])))
	copy(frame, prefix[:])
	if _, err := io.ReadFull(stream, frame[2:]); err != nil {
		t.Fatalf("read response body: %v", err)
	}
	resp := new(dns.Msg)
	resp.Data = frame
	if err := resp.Unpack(); err != nil {
		t.Fatalf("unpack response: %v", err)
	}
	resp.Data = nil
	return resp
}

// TestQUICServerConfigBounds pins the server-side quic.Config posture shared
// by the DoQ and DoH3 paths: no server keep-alive (a server PING keeps silent
// clients alive and pins their quicConnSem admission slot — idle reaping
// belongs to MaxIdleTimeout alone), no incoming uni streams on DoQ (RFC 9250
// §4.1: clients open only bidirectional streams; uni streams are pure memory
// exhaustion), a bounded uni-stream allowance on DoH3 (control + QPACK),
// and receive windows sized to DNS (≤64 KiB per message) instead of the
// quic-go 6 MB per-stream default.
func TestQUICServerConfigBounds(t *testing.T) {
	doqCfg := doqQUICConfig(config.DefaultQUICServerIdleTimeout, true)
	if doqCfg.KeepAlivePeriod != 0 {
		t.Errorf("DoQ server KeepAlivePeriod = %v, want 0 — a server PING defeats MaxIdleTimeout and pins admission slots", doqCfg.KeepAlivePeriod)
	}
	if doqCfg.MaxIncomingUniStreams != config.DefaultQUICMaxIncomingUniStreams {
		t.Errorf("DoQ MaxIncomingUniStreams = %d, want %d", doqCfg.MaxIncomingUniStreams, config.DefaultQUICMaxIncomingUniStreams)
	}
	if doqCfg.MaxStreamReceiveWindow != config.DefaultQUICStreamReceiveWindow || doqCfg.InitialStreamReceiveWindow != config.DefaultQUICStreamReceiveWindow {
		t.Errorf("DoQ stream receive windows = init %d / max %d, want %d", doqCfg.InitialStreamReceiveWindow, doqCfg.MaxStreamReceiveWindow, config.DefaultQUICStreamReceiveWindow)
	}
	if doqCfg.MaxConnectionReceiveWindow != config.DefaultQUICConnectionReceiveWindow || doqCfg.InitialConnectionReceiveWindow != config.DefaultQUICConnectionReceiveWindow {
		t.Errorf("DoQ connection receive windows = init %d / max %d, want %d", doqCfg.InitialConnectionReceiveWindow, doqCfg.MaxConnectionReceiveWindow, config.DefaultQUICConnectionReceiveWindow)
	}

	h3 := h3QUICConfig(config.DefaultQUICServerIdleTimeout, true)
	if h3.KeepAlivePeriod != 0 {
		t.Errorf("DoH3 server KeepAlivePeriod = %v, want 0", h3.KeepAlivePeriod)
	}
	if h3.MaxIncomingUniStreams != config.DefaultHTTP3MaxIncomingUniStreams {
		t.Errorf("DoH3 MaxIncomingUniStreams = %d, want %d", h3.MaxIncomingUniStreams, config.DefaultHTTP3MaxIncomingUniStreams)
	}
}

// startDOQConfigTestServer serves a loopback DoQ listener through the
// production handleDOQConnections path with an explicit quic.Config — the
// variant of startDOQTestServer for tests that must control the server
// config (shortened idle timeout, production stream bounds).
func startDOQConfigTestServer(t *testing.T, quicConfig *quic.Config) (*Server, *net.UDPAddr) {
	t.Helper()
	s, err := New(doqEchoHandler{}, &Config{SelfSigned: true, Domain: "doq.test"})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}

	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)
	transport := &quic.Transport{
		Conn:                udpConn,
		VerifySourceAddress: makeAddrValidator(addrCache),
	}

	quicTLSConfig := s.QUICTLSConfig().Clone()
	quicTLSConfig.NextProtos = config.NextProtoDOQ
	listener, err := transport.ListenEarly(quicTLSConfig, quicConfig)
	if err != nil {
		t.Fatalf("listen early: %v", err)
	}

	s.groups.quic.Go(func() error {
		defer zdnsutil.HandlePanic("DoQ server")
		s.handleDOQConnections(listener, addrCache)
		return nil
	})
	t.Cleanup(func() {
		s.cancel(nil)
		_ = listener.Close()
		_ = transport.Close()
		_ = udpConn.Close()
	})
	return s, listener.Addr().(*net.UDPAddr)
}

// TestDOQIdleConnectionReleasesAdmission pins the idle-reaping property the
// admission cap depends on: a connection that completes the handshake and
// then sends NOTHING must be closed by MaxIdleTimeout and release its
// quicConnSem slot.  A server-side KeepAlivePeriod defeats exactly this —
// the PING elicits the client's ACK, the ACK resets the idle timer, and 128
// silent clients lock the shared DoQ/DoH3 admission semaphore.
func TestDOQIdleConnectionReleasesAdmission(t *testing.T) {
	// Production builder with a shortened idle timeout so reaping is
	// observable in seconds (the keepalive clamp is min(period, idle/2), so
	// a set KeepAlivePeriod still pins the slot at this scale).
	s, addr := startDOQConfigTestServer(t, doqQUICConfig(2*time.Second, true))
	_, _ = dialDOQ(t, addr, doqTLSConfig(nil), false)

	// Admission: the accepted idle conn holds exactly one sem slot.
	deadline := time.Now().Add(2 * time.Second)
	for len(s.quicConnSem) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(s.quicConnSem); got != 1 {
		t.Fatalf("admission slots held after handshake = %d, want 1", got)
	}

	// Idle reaping: with no traffic in either direction the server must
	// close the conn at the negotiated idle timeout (~2s + PTO) and free
	// the slot.  A keepalive-configured server keeps it alive indefinitely.
	deadline = time.Now().Add(8 * time.Second)
	for len(s.quicConnSem) == 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(s.quicConnSem); got != 0 {
		t.Fatalf("idle DoQ connection still holds its admission slot 8s after handshake (slots=%d) — server keep-alive defeats MaxIdleTimeout", got)
	}
}

// TestDOQUniStreamsRejectedAndQueriesWork pins the RFC 9250 §4.1 posture:
// the server grants zero unidirectional streams (clients open only
// bidirectional streams on DoQ), so a client uni-stream attempt is refused,
// while a normal bidirectional query on the same connection is served.
func TestDOQUniStreamsRejectedAndQueriesWork(t *testing.T) {
	_, addr := startDOQConfigTestServer(t, doqQUICConfig(config.DefaultQUICServerIdleTimeout, true))
	_, conn := dialDOQ(t, addr, doqTLSConfig(nil), false)

	if uni, err := conn.OpenUniStream(); err == nil {
		// The server advertised no uni-stream credit — a local open must
		// fail.  If it somehow succeeded, the first write is answered with
		// a STREAM_LIMIT_ERROR connection close; both are refusals.
		_, _ = uni.Write([]byte{0})
		t.Fatal("client opened a unidirectional stream — server grants uni-stream credit (memory-exhaustion surface)")
	}

	// A normal bidirectional query on the same connection still works.
	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp := doqReadResponse(t, stream)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("query rcode = %d, want NOERROR", resp.Rcode)
	}
}

// TestDOQOversizedResponseResetsStream pins RFC 9250 §4.3.2: an oversized
// response abandons the transaction with RESET_STREAM / DOQ_INTERNAL_ERROR —
// returning without the reset leaves the stream open with no FIN and the
// client hangs until its own timeout.
func TestDOQOversizedResponseResetsStream(t *testing.T) {
	addr := startDOQTestServer(t, doqOversizedHandler{})
	_, conn := dialDOQ(t, addr, doqTLSConfig(nil), false)

	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	_, rerr := stream.Read(buf)
	var sErr *quic.StreamError
	if !errors.As(rerr, &sErr) {
		t.Fatalf("read after oversized response = %v, want a stream reset (RFC 9250 §4.3.2 DOQ_INTERNAL_ERROR)", rerr)
	}
	if sErr.ErrorCode != quic.StreamErrorCode(doq.QUICCodeInternalError) || !sErr.Remote {
		t.Fatalf("stream error code = %d remote=%v, want remote DOQ_INTERNAL_ERROR (%d)", sErr.ErrorCode, sErr.Remote, doq.QUICCodeInternalError)
	}
}

// TestDOQZeroMessageIDServed pins the compliant path: a query with ID=0 is
// served normally (RFC 9250 §4.2.1).
func TestDOQZeroMessageIDServed(t *testing.T) {
	addr := startDOQTestServer(t, doqEchoHandler{})
	_, conn := dialDOQ(t, addr, doqTLSConfig(nil), false)

	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stream.Close() // client FIN per RFC 9250 §4.1

	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp := doqReadResponse(t, stream)
	if resp.ID != 0 || !resp.Response || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("unexpected response: id=%x qr=%v rcode=%d", resp.ID, resp.Response, resp.Rcode)
	}
}

// TestDOQNonZeroMessageIDAbortsConnection pins RFC 9250 §4.2.1/§4.3.3: a
// query with a non-zero DNS Message ID is a protocol error — the connection
// is aborted with DOQ_PROTOCOL_ERROR and no DNS response is written.
func TestDOQNonZeroMessageIDAbortsConnection(t *testing.T) {
	addr := startDOQTestServer(t, doqEchoHandler{})
	_, conn := dialDOQ(t, addr, doqTLSConfig(nil), false)

	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0x1234, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	var appErr *quic.ApplicationError
	if _, rerr := stream.Read(buf); !errors.As(rerr, &appErr) {
		t.Fatalf("read = %v, want an application error", rerr)
	}
	if appErr.ErrorCode != doq.QUICCodeProtocolError {
		t.Fatalf("error code = %d, want DOQ_PROTOCOL_ERROR (%d)", appErr.ErrorCode, doq.QUICCodeProtocolError)
	}
}

// TestDOQ0RTTNonReplayableRefusedWithTooEarlyEDE pins RFC 9250 §4.5: a
// non-replayable transaction (opcode other than QUERY/NOTIFY) received in
// 0-RTT is refused with EDE "Too Early" (RFC 8914 info-code 26) in the OPT.
func TestDOQ0RTTNonReplayableRefusedWithTooEarlyEDE(t *testing.T) {
	addr := startDOQTestServer(t, doqEchoHandler{})
	cache := stdtls.NewLRUClientSessionCache(2)
	tlsCfg := doqTLSConfig(cache)

	// Warm-up connection (1-RTT) collects the session ticket.
	_, conn1 := dialDOQ(t, addr, tlsCfg, false)
	time.Sleep(250 * time.Millisecond) // session ticket delivery
	_ = conn1.CloseWithError(doq.QUICCodeNoError, "")

	// 0-RTT connection carrying a non-replayable UPDATE transaction.
	_, conn2 := dialDOQ(t, addr, tlsCfg, true)
	if !conn2.ConnectionState().Used0RTT {
		t.Fatal("0-RTT did not engage — the test would exercise the wrong path")
	}
	stream, err := conn2.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0, dns.OpcodeUpdate)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp := doqReadResponse(t, stream)
	if resp.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %d, want REFUSED for a non-replayable 0-RTT transaction", resp.Rcode)
	}
	found := false
	for _, opt := range resp.Pseudo {
		if ede, ok := opt.(*dns.EDE); ok && ede.InfoCode == dns.ExtendedErrorTooEarly {
			found = true
		}
	}
	if !found {
		t.Fatalf("response OPT carries no EDE Too Early (%d): pseudo = %v", dns.ExtendedErrorTooEarly, resp.Pseudo)
	}
}

// TestDOQStreamCancelMidResolutionDiscardsResponse pins RFC 9250 §4.3.1: a
// client STOP_SENDING that arrives while the query is processing abandons
// the transaction — no response is written to the dead stream (the server
// signals the abandonment with RESET_STREAM / DOQ_REQUEST_CANCELLED), and
// the connection stays healthy for later transactions.
func TestDOQStreamCancelMidResolutionDiscardsResponse(t *testing.T) {
	handler := &doqSlowCountingHandler{delay: 400 * time.Millisecond}
	addr := startDOQTestServer(t, handler)
	_, conn := dialDOQ(t, addr, doqTLSConfig(nil), false)

	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if _, err := stream.Write(doqQueryFrame(t, 0, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write: %v", err)
	}

	// Let the server enter the slow query processing first, then cancel
	// (RFC 9250 §4.3.1: the client cancels via STOP_SENDING).
	time.Sleep(100 * time.Millisecond)
	stream.CancelRead(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))

	// The handler did run — the cancellation arrived mid-resolution, not
	// before serving.
	deadline := time.Now().Add(2 * time.Second)
	for handler.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := handler.calls.Load(); got != 1 {
		t.Fatalf("handler calls = %d, want 1 (cancel must land mid-resolution)", got)
	}

	// No DNS response reaches the client: the reads abort on the stream
	// reset (locally from CancelRead, or from the server's RESET_STREAM) —
	// never a framed DNS message.
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	if n, rerr := stream.Read(buf); rerr == nil && n >= zdnsutil.DNSFramePrefixLen {
		t.Fatalf("read %d bytes after cancellation — a response was written to the cancelled stream", n)
	}

	// Give the server's discard path time to run, then verify the
	// connection (and its pools/semaphores) stayed healthy: a fresh stream
	// on the SAME connection is served normally.
	time.Sleep(500 * time.Millisecond)
	s2, err := conn.OpenStream()
	if err != nil {
		t.Fatalf("open stream after cancellation: %v", err)
	}
	if _, err := s2.Write(doqQueryFrame(t, 0, dns.OpcodeQuery)); err != nil {
		t.Fatalf("write after cancellation: %v", err)
	}
	_ = s2.Close()
	_ = s2.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp := doqReadResponse(t, s2)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("post-cancel query rcode = %d, want NOERROR — connection unhealthy after stream cancellation", resp.Rcode)
	}
}

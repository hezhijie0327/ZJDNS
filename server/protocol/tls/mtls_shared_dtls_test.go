package tls

import (
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/pion/dtls/v4"
)

// The shared-port DTLS path (HandleDTLSFromPacketListener — DTLS demuxed off
// a UDP port shared with DTLCP) must arm the same mTLS gate as the dedicated
// listener: a configured client CA requires and verifies a client
// certificate on EVERY DTLS handshake, shared port or not.  The invariant is
// asserted at the listener — a handshake only completes (listener.Accept
// returns) when the client certificate verified — because a TLS 1.3 client
// legitimately completes its side before the server processes (and aborts
// on) its empty Certificate message.

// ---------------------------------------------------------------------------
// Test harness: a dtlsnet.PacketListener over one real UDP socket, handing
// out per-source filtered PacketConns (the loopback twin of the shared
// manager's dtlsPacketListener, minus the demux integration).
// ---------------------------------------------------------------------------

type plHarness struct {
	sock    *net.UDPConn
	accepts chan *filteredDTLSConn
}

type filteredDTLSConn struct {
	sock   *net.UDPConn
	peer   *net.UDPAddr
	in     chan []byte
	closed atomic.Bool
	rdl    atomic.Value // read deadline (time.Time)
}

func newPLHarness(sock *net.UDPConn) *plHarness {
	h := &plHarness{sock: sock, accepts: make(chan *filteredDTLSConn, 8)}
	go h.dispatch()
	return h
}

func (h *plHarness) dispatch() {
	peers := make(map[string]chan []byte)
	buf := make([]byte, 65535)
	for {
		n, from, err := h.sock.ReadFromUDP(buf)
		if err != nil {
			close(h.accepts)
			return
		}
		key := from.String()
		ch, ok := peers[key]
		if !ok {
			ch = make(chan []byte, 64)
			peers[key] = ch
			h.accepts <- &filteredDTLSConn{sock: h.sock, peer: from, in: ch}
		}
		b := make([]byte, n)
		copy(b, buf[:n])
		select {
		case ch <- b:
		default: // drop — the handshake retransmit covers loss
		}
	}
}

func (h *plHarness) Accept() (net.PacketConn, net.Addr, error) {
	c, ok := <-h.accepts
	if !ok {
		return nil, nil, net.ErrClosed
	}
	// The peer address is the server flight's write target — a nil addr
	// fails every server WriteTo and the handshake dies silently.
	return c, c.peer, nil
}

func (h *plHarness) Close() error   { return h.sock.Close() }
func (h *plHarness) Addr() net.Addr { return h.sock.LocalAddr() }

func (c *filteredDTLSConn) ReadFrom(p []byte) (int, net.Addr, error) {
	dl, _ := c.rdl.Load().(time.Time)
	var timer <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = time.After(d)
	}
	select {
	case b, ok := <-c.in:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		return copy(p, b), c.peer, nil
	case <-timer:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *filteredDTLSConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.sock.WriteToUDP(p, c.peer)
}

func (c *filteredDTLSConn) Close() error {
	c.closed.Store(true)
	return nil
}

func (c *filteredDTLSConn) LocalAddr() net.Addr { return c.sock.LocalAddr() }

func (c *filteredDTLSConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *filteredDTLSConn) SetReadDeadline(t time.Time) error {
	c.rdl.Store(t)
	return nil
}

func (c *filteredDTLSConn) SetWriteDeadline(time.Time) error { return nil }

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// armedSharedDTLSServer starts the CA-armed server through the production
// shared-port entry (HandleDTLSFromPacketListener over the harness) and
// returns the server address plus a client socket.  The pion handshake is
// lazy on both sides: the client forces its side by writing the query
// through the dtls.Conn; the server forces its side through
// ServeDatagrams' first read — so the serve verdict below is real.
func armedSharedDTLSServer(t *testing.T, h *ipCaptureHandler, fx *mtlsFixture) (*net.UDPAddr, *net.UDPConn) {
	t.Helper()
	srv, err := New(h, &Config{
		SelfSigned:   true,
		Domain:       "mtls.test",
		ClientCAFile: fx.caFile,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown() })

	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen server socket: %v", err)
	}
	go func() { _ = srv.HandleDTLSFromPacketListener(newPLHarness(sock)) }()
	t.Cleanup(func() { _ = sock.Close() })

	clientSock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client socket: %v", err)
	}
	t.Cleanup(func() { _ = clientSock.Close() })
	return sock.LocalAddr().(*net.UDPAddr), clientSock
}

// queryThroughDTLS completes the client handshake (with or without a
// certificate per opts) by sending one DNS query THROUGH the dtls.Conn —
// the lazy handshake runs on that first write — and returns whether a
// response came back within the wait window.
func queryThroughDTLS(t *testing.T, clientSock *net.UDPConn, serverAddr *net.UDPAddr, opts []dtls.ClientOption) bool {
	t.Helper()
	conn, err := dtls.Client(clientSock, serverAddr, opts...)
	if err != nil {
		t.Logf("client handshake failed: %v", err)
		// A handshake the server aborts may surface here (DTLS 1.2) or at
		// the write below (DTLS 1.3) — both mean "not served".
		return false
	}
	defer func() { _ = conn.Close() }()

	q := dnsutil.SetQuestion(new(dns.Msg), "mtls.test.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	buf := make([]byte, 4096)
	for range 3 {
		if _, werr := conn.Write(q.Data); werr != nil {
			t.Logf("query write failed: %v", werr)
			return false // the aborted handshake eats the query — not served
		}
		_ = clientSock.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if _, _, rerr := clientSock.ReadFromUDP(buf); rerr == nil {
			return true
		}
	}
	return false
}

// TestMTLSSharedDTLSRequiresClientCert: with certificate.tls.client_ca_file
// armed, a client presenting NO certificate must never get a query served
// over the shared-port DTLS path — exactly as on the dedicated listener.
func TestMTLSSharedDTLSRequiresClientCert(t *testing.T) {
	h := &ipCaptureHandler{}
	fx := mintMTLSFixture(t, "mtls.test", "shared-client")
	serverAddr, clientSock := armedSharedDTLSServer(t, h, fx)

	if queryThroughDTLS(t, clientSock, serverAddr,
		[]dtls.ClientOption{dtls.WithInsecureSkipVerify(true)}) {
		t.Fatal("a query was served over the shared-port DTLS path WITHOUT a client certificate — mTLS bypass")
	}
	if ipGot, _ := h.snapshot(); ipGot != nil {
		t.Fatal("handler served a query from a certificate-less DTLS client — mTLS bypass")
	}
}

// TestMTLSSharedDTLSAcceptsValidClient: the control — a client presenting a
// certificate chaining to the armed CA completes the handshake and gets its
// query served (the gate rejects, it does not over-arm).
func TestMTLSSharedDTLSAcceptsValidClient(t *testing.T) {
	h := &ipCaptureHandler{}
	fx := mintMTLSFixture(t, "mtls.test", "shared-valid-client")
	serverAddr, clientSock := armedSharedDTLSServer(t, h, fx)

	if !queryThroughDTLS(t, clientSock, serverAddr,
		[]dtls.ClientOption{dtls.WithInsecureSkipVerify(true), dtls.WithCertificates(fx.clientCert)}) {
		t.Fatal("a query from a valid-certificate DTLS client was NOT served — the shared-port gate over-arms")
	}
	if ipGot, _ := h.snapshot(); ipGot == nil {
		t.Fatal("handler did not serve the valid client's query — the shared-port gate over-arms")
	}
}

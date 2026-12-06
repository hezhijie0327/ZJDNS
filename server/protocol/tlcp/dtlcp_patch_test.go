// Pins the build-time gotlcp patches (third_party/patches/gotlcp/): without
// them every DTLCP handshake stalls one retransmit interval and a closed
// connection never tells its peer.

package tlcp

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"gitee.com/Trisia/gotlcp/dtlcp"
)

// dtlcpPatchHandshakeBudget sits between a loopback handshake (a few ms) and
// the retransmit interval (1 s) the unpatched client waits after
// HelloVerifyRequest.
const dtlcpPatchHandshakeBudget = 500 * time.Millisecond

// startDTLCPatchPair runs a gotlcp server and client over loopback UDP with
// the listener's self-signed SM2 certificate pair.  The server completes its
// handshake, reads one datagram (reported on ping) and parks in a read until
// closed.
func startDTLCPatchPair(tb testing.TB) (server, client *dtlcp.Conn, ping <-chan error) {
	tb.Helper()
	_, _, signCert, encCert, err := generateSelfSignedSMCerts("zjdns-test.local")
	if err != nil {
		tb.Fatalf("generate certs: %v", err)
	}
	serverPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	clientPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	server = dtlcp.Server(serverPC, clientPC.LocalAddr(), &dtlcp.Config{
		Certificates:     []dtlcp.Certificate{signCert, encCert},
		CurvePreferences: []dtlcp.CurveID{dtlcp.CurveSM2},
	})
	client = dtlcp.Client(clientPC, serverPC.LocalAddr(), &dtlcp.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: loopback test — self-signed certificate pair
	})
	pingCh := make(chan error, 1)
	served := make(chan struct{})
	go func() {
		defer close(served)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.HandshakeContext(ctx)
		buf := make([]byte, 1500)
		_, _, err := server.ReadFrom(buf)
		pingCh <- err
		_, _, _ = server.ReadFrom(buf)
	}()
	tb.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
		_ = clientPC.Close()
		_ = serverPC.Close()
		<-served
	})
	return server, client, pingCh
}

// handshakeDTLCPPair completes the client handshake and proves both sides are
// up with one encrypted datagram.
func handshakeDTLCPPair(t *testing.T, client *dtlcp.Conn, ping <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if elapsed := time.Since(start); elapsed > dtlcpPatchHandshakeBudget {
		t.Fatalf("handshake took %v (budget %v) — the cookie-carrying ClientHello waited for the retransmit timer", elapsed, dtlcpPatchHandshakeBudget)
	}

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	select {
	case err := <-ping:
		if err != nil {
			t.Fatalf("server read: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never received the datagram")
	}
}

// TestDTLCPPatch_HandshakeIsPrompt pins patch 0001: the client `break`s out
// of the read loop — not the switch — after HelloVerifyRequest, so the
// cookie-carrying ClientHello goes out at once.  Unpatched it waited a full
// retransmit interval, a stall every DTLCP upstream handshake paid.
func TestDTLCPPatch_HandshakeIsPrompt(t *testing.T) {
	_, client, ping := startDTLCPatchPair(t)
	handshakeDTLCPPair(t, client, ping)
}

// TestDTLCPPatch_CloseNotifiesPeer pins patch 0002: Close sends close_notify
// before tearing down its socket.  Unpatched it closed the socket first, so
// the alert never left, Close reported a write on a closed connection and the
// peer learned of the close only by timing out.
func TestDTLCPPatch_CloseNotifiesPeer(t *testing.T) {
	server, client, ping := startDTLCPatchPair(t)
	handshakeDTLCPPair(t, client, ping)

	closed := make(chan error, 1)
	go func() {
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := client.Read(make([]byte, 1500))
		closed <- err
	}()

	if err := server.Close(); err != nil {
		t.Fatalf("server Close = %v, want nil (close_notify sent)", err)
	}
	select {
	case err := <-closed:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("client Read = %v, want io.EOF (close_notify)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the client never learned of the close")
	}
}

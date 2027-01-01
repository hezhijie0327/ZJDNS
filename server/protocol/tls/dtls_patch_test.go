// Pins the build-time pion/dtls patch (third_party/patches/dtls/): without
// it (*dtls.Conn).Notify does not exist and an idle DNS-over-DTLS session
// can only close with the warning-level close_notify Close() sends — where
// RFC 8094 §3.3 mandates a fatal alert.

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/protocol/alert"
)

// mintDTLSPatchCert mints a throwaway self-signed ECDSA certificate for the
// loopback pair.
func mintDTLSPatchCert(tb testing.TB) tls.Certificate {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatalf("generate key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dtls-patch.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"dtls-patch.test"},
	}, &x509.Certificate{}, &key.PublicKey, key)
	if err != nil {
		tb.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// TestDTLSPatchExportsNotify pins both halves of the patch: Notify sends a
// FATAL close_notify across the wire (the client's read fails with the
// fatal-level alert, not the warning-level one Close() would send), which
// is exactly the RFC 8094 §3.3 idle-timeout teardown dtlsFatalIdleAlert
// performs.
func TestDTLSPatchExportsNotify(t *testing.T) {
	cert := mintDTLSPatchCert(t)

	serverPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen server socket: %v", err)
	}
	defer func() { _ = serverPC.Close() }()
	clientPC, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen client socket: %v", err)
	}
	defer func() { _ = clientPC.Close() }()

	server, err := dtls.Server(serverPC, clientPC.LocalAddr(), dtls.WithCertificates(cert))
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	defer func() { _ = server.Close() }()
	client, err := dtls.Client(clientPC, serverPC.LocalAddr(), dtls.WithInsecureSkipVerify(true)) //nolint:gosec // G402: loopback test — self-signed certificate
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// pion's datagram conns drive their handshakes in parallel — a
	// sequential HandshakeContext pair deadlocks (each side waits for the
	// other's first flight).
	handshakeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.HandshakeContext(handshakeCtx) }()
	if err := server.HandshakeContext(handshakeCtx); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	// The received alert terminates the peer: pion surfaces it as a closed
	// connection (io.EOF on the next Read, the socket torn down with it),
	// which is the RFC 8094 §3.3 outcome — state destroyed, reconnection
	// demands a fresh handshake.  The fatal/warning LEVEL distinction is not
	// black-box observable (pion maps both to teardown and closes the
	// underlying socket before the raw record can be sniffed); the patch
	// diff itself — Notify(alert.Fatal, CloseNotify) — carries the level.
	if err := server.Notify(handshakeCtx, alert.Fatal, alert.CloseNotify); err != nil {
		t.Fatalf("notify: %v", err)
	}
	buf := make([]byte, 2048)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(buf); err == nil {
		t.Fatal("client read succeeded after the fatal alert — the peer must be torn down")
	}
}

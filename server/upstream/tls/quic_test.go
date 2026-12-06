package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	cryptoTLS "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
	"zjdns/config"
	socks5 "zjdns/server/upstream/socks5"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/quic-go/quic-go"
)

// testCertificate mints an ephemeral self-signed certificate for the QUIC
// test server (the client connects with SkipTLSVerify).
func testCertificate(t *testing.T) cryptoTLS.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "doq.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"doq.test"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	cert, err := cryptoTLS.X509KeyPair(pemCert(der), pemKey(key))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	return cert
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemKey(key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

// TestDOQQueryStreamSendsFIN pins RFC 9250 §4.1: the client MUST indicate
// through the STREAM FIN mechanism that no further data will be sent.  A
// compliant server MAY defer processing until the FIN arrives, so the FIN
// must already be observable on the query stream BEFORE the server writes
// the response — a server that waits for it (allowed by §4.1) hangs
// otherwise.
func TestDOQQueryStreamSendsFIN(t *testing.T) {
	srvTLS := &cryptoTLS.Config{
		Certificates: []cryptoTLS.Certificate{testCertificate(t)},
		NextProtos:   config.NextProtoDOQ,
		MinVersion:   cryptoTLS.VersionTLS13,
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	defer func() { _ = udpConn.Close() }()
	transport := &quic.Transport{Conn: udpConn}
	defer func() { _ = transport.Close() }()
	listener, err := transport.Listen(srvTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()

	finObserved := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			finObserved <- err
			return
		}
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			finObserved <- err
			return
		}
		// Read the RFC 9250 frame (2-byte length prefix + message).
		var prefix [2]byte
		if _, err := io.ReadFull(stream, prefix[:]); err != nil {
			finObserved <- err
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(prefix[:]))
		if _, err := io.ReadFull(stream, body); err != nil {
			finObserved <- err
			return
		}
		// §4.1: the client's FIN must be observable before the response —
		// a probe read reports EOF.  Under a non-compliant client this
		// read times out (the stream would stay half-open).
		_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
		var probe [1]byte
		_, probeErr := stream.Read(probe[:])
		finObserved <- probeErr

		// Answer only after asserting the FIN.
		resp := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
		resp.ID = 0 // RFC 9250 §4.2.1: response ID must be zero
		resp.Response = true
		if err := resp.Pack(); err != nil {
			return
		}
		if _, err := stream.Write(resp.Data); err != nil {
			return
		}
		_ = stream.Close() // server-side FIN per §4.1
	}()

	noProxy := func(*config.UpstreamServer) *socks5.Dialer { return nil }
	c := New(nil, nil, nil, nil, nil, nil, nil, noProxy, 2*time.Second)
	defer c.Close()

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	msg.ID = 0x1234
	server := &config.UpstreamServer{Address: listener.Addr().String(), SkipTLSVerify: true}
	resp, err := c.ExecuteQUIC(context.Background(), msg, server)
	if err != nil {
		t.Fatalf("ExecuteQUIC: %v", err)
	}
	select {
	case probeErr := <-finObserved:
		if !errors.Is(probeErr, io.EOF) {
			t.Fatalf("query stream FIN not observed before the response: %v", probeErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server handler did not complete")
	}
	if resp.ID != 0x1234 || !resp.Response {
		t.Fatalf("unexpected response: id=%x qr=%v", resp.ID, resp.Response)
	}
}

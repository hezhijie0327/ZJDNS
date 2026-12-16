// Stamp certificate-hash pinning (draft-denis-dns-stamps §6.2.1): the
// shared VerifyCertPins helper, the pinned-name gate on the client configs
// (an ODoH relay hop verified under another name never inherits the
// target's pins), and the end-to-end enforcement on a self-signed DoT
// upstream — skip_tls_verify=true is the classic self-hosted shape, where
// the pin is the only authentication left.  With skip_tls_verify=false the
// self-signed upstream dies at the standard chain validation BEFORE the
// pin check ever runs (RFC 5280 on top), so the in-process handshake cases
// all run with skip_tls_verify=true.

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/proxy"
	ztransport "zjdns/server/transport"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	eTLS "gitlab.com/go-extension/tls"
)

// newSelfSignedCert mints the in-process upstream's self-signed leaf.
func newSelfSignedCert(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "stub.test"},
		DNSNames:     []string{"stub.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert, priv
}

// TestVerifyCertPins pins the shared helper: no pins admits anything, a
// matching digest admits the chain, otherwise the error names the cause.
func TestVerifyCertPins(t *testing.T) {
	cert, _ := newSelfSignedCert(t)
	raw := func(c *x509.Certificate) []byte { return c.Raw }
	chain := []*x509.Certificate{cert}
	if err := ztransport.VerifyCertPins(chain, raw, nil); err != nil {
		t.Fatalf("no pins: %v, want nil", err)
	}
	pin := sha256.Sum256(cert.Raw)
	if err := ztransport.VerifyCertPins(chain, raw, [][]byte{pin[:]}); err != nil {
		t.Fatalf("matching pin: %v, want nil", err)
	}
	err := ztransport.VerifyCertPins(chain, raw, [][]byte{make([]byte, 32)})
	if err == nil || !strings.Contains(err.Error(), "certificate hash mismatch") {
		t.Fatalf("wrong pin: %v, want certificate hash mismatch", err)
	}
}

// TestClientConfigPinGate pins the pinned-name gate on both client config
// builders: a hop verified as the pinned name is pinned, and a hop verified
// under any other name (the ODoH relay) is NOT.
func TestClientConfigPinGate(t *testing.T) {
	cert, _ := newSelfSignedCert(t)
	pin := sha256.Sum256(cert.Raw)
	server := &config.UpstreamServer{
		Address:       "stub.test:853",
		ServerName:    "stub.test",
		SkipTLSVerify: true,
		CertHashes:    [][]byte{pin[:]},
	}
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	c := New(nil, nil, nil, nil, nil, nil, nil, noProxy, time.Second)
	leaf := []*x509.Certificate{cert}

	eVerify := c.eTLSClientConfig(server).VerifyConnection
	if err := eVerify(eTLS.ConnectionState{ServerName: "relay.example", PeerCertificates: leaf}); err != nil {
		t.Fatalf("relay hop pinned: %v, want nil (pins belong to the target)", err)
	}
	if err := eVerify(eTLS.ConnectionState{ServerName: "stub.test", PeerCertificates: leaf}); err != nil {
		t.Fatalf("pinned hop with the pinned cert: %v, want nil", err)
	}

	sVerify := c.stdTLSConfig(server).VerifyConnection
	if err := sVerify(stdtls.ConnectionState{ServerName: "relay.example", PeerCertificates: leaf}); err != nil {
		t.Fatalf("relay hop pinned: %v, want nil (pins belong to the target)", err)
	}
	if err := sVerify(stdtls.ConnectionState{ServerName: "stub.test", PeerCertificates: leaf}); err != nil {
		t.Fatalf("pinned hop with the pinned cert: %v, want nil", err)
	}
}

// startDoTStub serves one framed DoT exchange per accepted connection on a
// loopback listener until the test ends.
func startDoTStub(t *testing.T, cert *x509.Certificate, key *ecdsa.PrivateKey) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &stdtls.Config{
		Certificates: []stdtls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		NextProtos:   []string{"dot"},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				tc := stdtls.Server(conn, cfg)
				buf := make([]byte, 2)
				if _, err := io.ReadFull(tc, buf); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(buf))
				if _, err := io.ReadFull(tc, body); err != nil {
					return
				}
				q := new(dns.Msg)
				frame := make([]byte, 2+len(body))
				copy(frame, buf)
				copy(frame[2:], body)
				q.Data = frame // fork-style frame: prefix + body
				if err := q.Unpack(); err != nil {
					return
				}
				resp := zdnsutil.SetReply(new(dns.Msg), q)
				// Pack emits the fork-style frame (2-byte prefix + message) —
				// exactly the DoT wire form.
				if err := resp.Pack(); err != nil {
					return
				}
				_, _ = tc.Write(resp.Data)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	return ln.Addr().String()
}

// TestExecuteTLSCertPins is the end-to-end case: a self-signed DoT upstream
// with skip_tls_verify=true is authenticated by its pin alone — a wrong
// hash dies with the named cause, the correct hash answers, and no pins is
// unchanged behaviour.
func TestExecuteTLSCertPins(t *testing.T) {
	cert, key := newSelfSignedCert(t)
	addr := startDoTStub(t, cert, key)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	newStack := func() *Client {
		c := New(nil, nil, connpool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns), nil, nil, nil, nil, noProxy, 5*time.Second)
		t.Cleanup(c.Close)
		return c
	}

	// (b) red case: a pin that matches nothing must fail the handshake.
	c := newStack()
	bad := &config.UpstreamServer{
		Address:       addr,
		ServerName:    "stub.test",
		SkipTLSVerify: true,
		CertHashes:    [][]byte{make([]byte, 32)},
	}
	_, err := c.ExecuteTLS(context.Background(), query, bad)
	if err == nil || !strings.Contains(err.Error(), "certificate hash mismatch") {
		t.Fatalf("wrong pin accepted: %v, want certificate hash mismatch", err)
	}

	// (a) the correct pin answers.
	c = newStack()
	good := &config.UpstreamServer{
		Address:       addr,
		ServerName:    "stub.test",
		SkipTLSVerify: true,
		CertHashes:    [][]byte{pinHash(cert)},
	}
	if _, err := c.ExecuteTLS(context.Background(), query, good); err != nil {
		t.Fatalf("correct pin rejected: %v", err)
	}

	// (c) no pins — unchanged behaviour.
	c = newStack()
	plain := &config.UpstreamServer{
		Address:       addr,
		ServerName:    "stub.test",
		SkipTLSVerify: true,
	}
	if _, err := c.ExecuteTLS(context.Background(), query, plain); err != nil {
		t.Fatalf("unpinned upstream rejected: %v", err)
	}
}

// pinHash is the draft's stamp hash: SHA-256 over the whole DER certificate.
func pinHash(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

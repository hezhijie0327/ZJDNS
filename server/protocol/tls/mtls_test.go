// Inbound mTLS (RFC 8446 §4.3.2/§4.4.2) e2e over DoT: a client without a
// certificate fails the handshake; a client presenting one chaining to
// certificate.tls client_ca_file is served, and its "{name}.{domain}" SAN
// lands in RequestMeta.ClientName ahead of the SNI credential.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	tls "crypto/tls"
	eTLS "gitlab.com/go-extension/tls"
)

// mtlsFixture holds the PEM paths of a minted CA and one client certificate
// (SAN "{name}.{domain}", CN {name}, ExtKeyUsageClientAuth).
type mtlsFixture struct {
	caFile       string
	clientCert   tls.Certificate
	clientDomain string
}

func mintMTLSFixture(t testing.TB, domain, name string) *mtlsFixture {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zjdns-mtls-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name + "." + domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caTmpl, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}

	caFile := filepath.Join(dir, "client-ca.pem")
	caBundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caFile, caBundle, 0o600); err != nil {
		t.Fatalf("write CA bundle: %v", err)
	}

	clientCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	clientKeyPEM, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyDER := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyPEM})
	clientCertFile := filepath.Join(dir, "client.pem")
	clientKeyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientCertFile, clientCertPEM, 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	if err := os.WriteFile(clientKeyFile, keyDER, 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	clientPair, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}
	return &mtlsFixture{caFile: caFile, clientCert: clientPair, clientDomain: name + "." + domain}
}

// startMTLSServer starts the DoT listener with mTLS armed; the handler
// records meta.ClientName.  Returns the loopback listener address.
func startMTLSServer(t *testing.T, fx *mtlsFixture, domain string) (*Server, *ipCaptureHandler, string) {
	t.Helper()
	// ResolveBindAddrs takes a bare port — grab a free one first.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("grab free port: %v", err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("close port probe: %v", err)
	}
	h := &ipCaptureHandler{}
	srv, err := New(h, &Config{
		TLSPort:      port,
		SelfSigned:   true,
		Domain:       domain,
		ClientCAFile: fx.caFile,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.startDOTServer(); err != nil {
		t.Fatalf("start DoT server: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	// Port 0 binds every interface — pick the loopback listener.
	var addr string
	for _, l := range srv.dotListeners {
		if tcp, ok := l.Addr().(*net.TCPAddr); ok && tcp.IP.IsLoopback() {
			addr = l.Addr().String()
			break
		}
	}
	if addr == "" {
		t.Fatal("no loopback DoT listener")
	}
	return srv, h, addr
}

// dotExchange runs one framed DNS query over the DoT connection and waits
// for the response (RFC 7766 2-byte length prefix).
func dotExchange(t *testing.T, conn *tls.Conn, name string) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), name+".example.org.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	wire := q.Data[dns.MsgPrefixSize:]
	prefixed := make([]byte, 2+len(wire))
	prefixed[0] = byte(len(wire) >> 8) //nolint:gosec // G115: DNS messages are capped well below 64KiB
	prefixed[1] = byte(len(wire))      //nolint:gosec // G115: DNS messages are capped well below 64KiB
	copy(prefixed[2:], wire)
	if _, err := conn.Write(prefixed); err != nil {
		t.Fatalf("write query: %v", err)
	}
	prefix := make([]byte, 2)
	if _, err := io.ReadFull(conn, prefix); err != nil {
		t.Fatalf("read response prefix: %v", err)
	}
	n := int(prefix[0])<<8 | int(prefix[1])
	if _, err := io.ReadFull(conn, make([]byte, n)); err != nil {
		t.Fatalf("read response: %v", err)
	}
}

func TestMTLSDoT(t *testing.T) {
	const domain = "dns.example.org"
	fx := mintMTLSFixture(t, domain, "alice")
	srv, h, addr := startMTLSServer(t, fx, domain)
	_ = srv

	t.Run("no certificate is aborted", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{ //nolint:gosec // self-signed test server
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
			ServerName:         domain,
			MinVersion:         tls.VersionTLS13,
		})
		if err != nil {
			return // rejected at handshake time
		}
		// TLS 1.3: the client-visible handshake completes when the server
		// Finished arrives — the server processes the (empty) client
		// certificate flight afterwards, so the certificate_required abort
		// surfaces on the first exchange, not on Dial.
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		q := dnsutil.SetQuestion(new(dns.Msg), "alice.example.org.", dns.TypeA)
		if err := q.Pack(); err != nil {
			t.Fatalf("pack query: %v", err)
		}
		wire := q.Data[dns.MsgPrefixSize:]
		prefixed := make([]byte, 2+len(wire))
		prefixed[0], prefixed[1] = byte(len(wire)>>8), byte(len(wire)) //nolint:gosec // G115: DNS messages are capped well below 64KiB
		copy(prefixed[2:], wire)
		if _, err := conn.Write(prefixed); err != nil {
			return // abort already observed on write
		}
		if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
			return // connection killed by the server — expected
		}
		t.Fatal("query served without a client certificate — RequireAndVerifyClientCert did not arm")
	})

	t.Run("verified certificate is served with its identity", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{ //nolint:gosec // self-signed test server
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
			ServerName:         domain,
			MinVersion:         tls.VersionTLS13,
			Certificates:       []tls.Certificate{fx.clientCert},
		})
		if err != nil {
			t.Fatalf("handshake with client certificate failed: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		dotExchange(t, conn, "alice")
		if _, nameGot := h.snapshot(); nameGot != "alice" {
			t.Fatalf("RequestMeta.ClientName = %q, want %q (SAN %q)", nameGot, "alice", fx.clientDomain)
		}
	})
}

// TestETLSConfigForDOHCarriesMTLS pins the rider/standalone inheritance
// chain: the standalone JSON API listener and the standalone ODoH listener
// are built from ETLSConfigForDOH clones — the clones must carry the armed
// RequireAndVerifyClientCert + ClientCAs exactly like the DoT/DoH listeners.
func TestETLSConfigForDOHCarriesMTLS(t *testing.T) {
	ca := mintMTLSFixture(t, "dns.example.org", "alice")
	srv, _, _ := startMTLSServer(t, ca, "dns.example.org")
	cfg := srv.ETLSConfigForDOH()
	if cfg.ClientAuth != eTLS.RequireAndVerifyClientCert {
		t.Fatalf("ETLSConfigForDOH ClientAuth = %v, want RequireAndVerifyClientCert", cfg.ClientAuth)
	}
	if cfg.ClientCAs == nil {
		t.Fatal("ETLSConfigForDOH ClientCAs = nil, want the client CA pool")
	}
}

// TestMTLSDoTWithKTLS pins the composition order: the kTLS handoff
// (Conn.setup) runs AFTER readClientCertificate on every server path
// (kernel_linux.go arms unconditionally post-handshake; kernel_stub no-ops
// off Linux), so a mutual-TLS handshake completes with kernel offload
// enabled exactly as without it.
func TestMTLSDoTWithKTLS(t *testing.T) {
	const domain = "dns.example.org"
	fx := mintMTLSFixture(t, domain, "alice")
	h := &ipCaptureHandler{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("grab free port: %v", err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if err := ln.Close(); err != nil {
		t.Fatalf("close port probe: %v", err)
	}
	srv, err := New(h, &Config{
		TLSPort:      port,
		SelfSigned:   true,
		Domain:       domain,
		ClientCAFile: fx.caFile,
		KTLS:         &KTLSSettings{KernelTX: true, KernelRX: true},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.startDOTServer(); err != nil {
		t.Fatalf("start DoT server: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown()
	})
	var addr string
	for _, l := range srv.dotListeners {
		if tcp, ok := l.Addr().(*net.TCPAddr); ok && tcp.IP.IsLoopback() {
			addr = l.Addr().String()
			break
		}
	}
	if addr == "" {
		t.Fatal("no loopback DoT listener")
	}

	conn, err := tls.Dial("tcp", addr, &tls.Config{ //nolint:gosec // self-signed test server
		InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
		ServerName:         domain,
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{fx.clientCert},
	})
	if err != nil {
		t.Fatalf("mTLS + kTLS handshake failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	dotExchange(t, conn, "alice")
	if _, nameGot := h.snapshot(); nameGot != "alice" {
		t.Fatalf("RequestMeta.ClientName = %q, want %q", nameGot, "alice")
	}
}

// TestMTLSArmedOnEveryServerConfig pins the arming ORDER: every eTLS config
// the server holds (the per-listener clone included, not just the
// GetConfigForClient clones) must carry the armed RequireAndVerifyClientCert
// — cloning before arming leaves a config any future code path could use
// without the gate (handlers.go:190 re-clones baseTLSConfig per handshake,
// but nothing guarantees every listener keeps a GetConfigForClient).
func TestMTLSArmedOnEveryServerConfig(t *testing.T) {
	fx := mintMTLSFixture(t, "dns.example.org", "alice")
	srv, _, _ := startMTLSServer(t, fx, "dns.example.org")
	if srv.tlsConfig.ClientAuth != eTLS.RequireAndVerifyClientCert {
		t.Fatalf("tlsConfig.ClientAuth = %v, want RequireAndVerifyClientCert — the per-listener clone predates the arming block", srv.tlsConfig.ClientAuth)
	}
	if srv.tlsConfig.ClientCAs == nil {
		t.Fatal("tlsConfig.ClientCAs = nil, want the client CA pool")
	}
	if srv.baseTLSConfig.ClientAuth != eTLS.RequireAndVerifyClientCert {
		t.Fatalf("baseTLSConfig.ClientAuth = %v, want RequireAndVerifyClientCert", srv.baseTLSConfig.ClientAuth)
	}
	if srv.quicTLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("quicTLSConfig.ClientAuth = %v, want RequireAndVerifyClientCert", srv.quicTLSConfig.ClientAuth)
	}
}

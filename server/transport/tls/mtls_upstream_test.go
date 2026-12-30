// Outbound mTLS (RFC 8446 §4.3.2/§4.4.2) e2e: an upstream demanding a
// client certificate (RequireAndVerifyClientCert) is satisfied by the
// upstreams[].client_cert identity and refused without one.

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/server/proxy"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	eTLS "gitlab.com/go-extension/tls"

	zdnsutil "zjdns/internal/dnsutil"
)

// mintUpstreamMTLS mints a CA, a self-signed server certificate for
// server.test, and a client certificate chaining to the CA; the client pair
// is written as PEM files (the config the upstream carries is file-based).
func mintUpstreamMTLS(t *testing.T) (serverCert eTLS.Certificate, caPool *x509.CertPool, clientCertFile, clientKeyFile string) {
	t.Helper()
	dir := t.TempDir()
	mint := func(tmpl, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*ecdsa.PrivateKey, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatalf("create certificate: %v", err)
		}
		return key, der
	}

	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "upstream-mtls-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}

	serverTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "server.test"},
		DNSNames:     []string{"server.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverKey, serverDER := mint(serverTmpl, caTmpl, caKey)
	serverCert = eTLS.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "zjdns"},
		DNSNames:     []string{"zjdns.clients.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientKey, clientDER := mint(clientTmpl, caTmpl, caKey)

	clientCertFile = filepath.Join(dir, "client.pem")
	clientKeyFile = filepath.Join(dir, "client.key")
	if err := os.WriteFile(clientCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	if err := os.WriteFile(clientKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER}), 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}
	// ParseCertificate (not a hand-rolled &x509.Certificate{Raw: ...}): the
	// pool needs RawSubject — CertPool.AddCert stores it for Subjects(), and
	// an empty DN inside the certificate_authorities extension is a fatal
	// decode error for strict (fork/stdlib-strict) clients.
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)
	return serverCert, caPool, clientCertFile, clientKeyFile
}

// serveOneDoTQuery runs a RequireAndVerifyClientCert DoT server that answers
// exactly one framed query, echoing the question.
func serveOneDoTQuery(t *testing.T, serverCert *eTLS.Certificate, caPool *x509.CertPool) string {
	t.Helper()
	cfg := &eTLS.Config{
		Certificates: []eTLS.Certificate{*serverCert},
		ClientAuth:   eTLS.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		MinVersion:   eTLS.VersionTLS13,
	}
	ln, err := eTLS.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		prefix := make([]byte, 2)
		if _, err := io.ReadFull(conn, prefix); err != nil {
			return
		}
		n := int(prefix[0])<<8 | int(prefix[1])
		payload := make([]byte, n)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		var q dns.Msg
		// The fork's Unpack reads q.Data including the 2-byte ID prefix the
		// wire strips — re-attach a placeholder before unpacking.
		q.Data = append([]byte{0, 0}, payload...)
		if err := q.Unpack(); err != nil {
			return
		}
		resp := zdnsutil.SetReply(new(dns.Msg), &q)
		if err := resp.Pack(); err != nil {
			return
		}
		wire := resp.Data[dns.MsgPrefixSize:]
		out := make([]byte, 2+len(wire))
		out[0], out[1] = byte(len(wire)>>8), byte(len(wire)) //nolint:gosec // G115: DNS messages are capped well below 64KiB
		copy(out[2:], wire)
		_, _ = conn.Write(out)
	}()
	return ln.Addr().String()
}

func TestUpstreamMTLS(t *testing.T) {
	serverCert, caPool, clientCertFile, clientKeyFile := mintUpstreamMTLS(t)
	addr := serveOneDoTQuery(t, &serverCert, caPool)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	c := New(nil, nil, nil, nil, nil, nil, nil, noProxy, 5*time.Second)

	query := dnsutil.SetQuestion(new(dns.Msg), "example.org.", dns.TypeA)

	t.Run("client certificate satisfies the upstream", func(t *testing.T) {
		upstream := &config.UpstreamServer{
			Protocol:   config.ProtoTLS,
			Address:    addr,
			ServerName: "server.test",
			// The transport does not run the config-layer privacy-profile
			// validation; the self-signed test server needs the skip.
			SkipTLSVerify: true,
			ClientCert: &config.ClientCertSettings{
				CertFile: clientCertFile,
				KeyFile:  clientKeyFile,
			},
		}
		if _, err := c.ExecuteTLS(context.Background(), query, upstream); err != nil {
			t.Fatalf("exchange with client certificate failed: %v", err)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		serverCert2, caPool2, _, _ := mintUpstreamMTLS(t)
		addr2 := serveOneDoTQuery(t, &serverCert2, caPool2)
		upstream := &config.UpstreamServer{
			Protocol:      config.ProtoTLS,
			Address:       addr2,
			ServerName:    "server.test",
			SkipTLSVerify: true,
		}
		if _, err := c.ExecuteTLS(context.Background(), query, upstream); err == nil {
			t.Fatal("exchange without a client certificate accepted by a RequireAndVerifyClientCert upstream")
		} else if errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("exchange neither failed nor succeeded: %v", err)
		}
	})
}

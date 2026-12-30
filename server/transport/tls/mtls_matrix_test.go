// Client-side mTLS e2e across the standard-TLS transport matrix (RFC 8446
// §4.3.2/§4.4.2): an upstream demanding a client certificate is satisfied by
// upstreams[].client_cert and refused without one.  DoT/DoH/DoQ/DoH3 share
// the two client-config builders (eTLSClientConfig / stdTLSConfig) — DoT has
// its own file (mtls_upstream_test.go), DoH and DoQ cover the remaining two
// builders here, DoH3 rides the same stdTLSConfig as DoQ, and the JSON lines
// ride the DoH client.  ODoH hops derive from the same builders too.

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/proxy"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	stdtls "crypto/tls"
	"github.com/pion/dtls/v4"
	"github.com/quic-go/quic-go"
	eTLS "gitlab.com/go-extension/tls"
)

// matrixCA holds the minted CA material the matrix rigs share: the pool the
// rigs verify client chains against and the PEM files the upstream
// client_cert block points at.
type matrixCA struct {
	// (fields below)
	caPool         *x509.CertPool
	clientCert     stdtls.Certificate
	clientCertFile string
	clientKeyFile  string
}

func mintMatrixCA(t *testing.T) *matrixCA {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "matrix-mtls-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(cryptorand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "zjdns"},
		DNSNames:     []string{"zjdns.clients.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(cryptorand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}

	certFile := filepath.Join(dir, "client.pem")
	keyFile := filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0o600); err != nil {
		t.Fatalf("write client cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write client key: %v", err)
	}

	clientCert, err := stdtls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	return &matrixCA{caPool: caPool, clientCert: clientCert, clientCertFile: certFile, clientKeyFile: keyFile}
}

func matrixUpstream(addr, proto string, ca *matrixCA, withCert bool) *config.UpstreamServer {
	u := &config.UpstreamServer{
		Protocol:      proto,
		Address:       addr,
		ServerName:    "dns.example.org",
		SkipTLSVerify: true, // the rigs' server certificates are self-signed
	}
	if withCert {
		u.ClientCert = &config.ClientCertSettings{CertFile: ca.clientCertFile, KeyFile: ca.clientKeyFile}
	}
	return u
}

// startDOQMTLSStub serves DoQ exchanges on a loopback QUIC listener that
// requires and verifies a client certificate against caPool.
func startDOQMTLSStub(t *testing.T, ca *matrixCA) string {
	t.Helper()
	srvTLS := &stdtls.Config{
		Certificates: []stdtls.Certificate{testCertificate(t)},
		NextProtos:   config.NextProtoDOQ,
		MinVersion:   stdtls.VersionTLS13,
		ClientAuth:   stdtls.RequireAndVerifyClientCert,
		ClientCAs:    ca.caPool,
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	transport := &quic.Transport{Conn: udpConn}
	listener, err := transport.Listen(srvTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = transport.Close()
		_ = udpConn.Close()
	})
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					var prefix [2]byte
					if _, err := io.ReadFull(stream, prefix[:]); err != nil {
						_ = stream.Close()
						return
					}
					body := make([]byte, int(prefix[0])<<8|int(prefix[1]))
					if _, err := io.ReadFull(stream, body); err != nil {
						_ = stream.Close()
						return
					}
					q := new(dns.Msg)
					q.Data = append([]byte{0, 0}, body...)
					if err := q.Unpack(); err != nil {
						_ = stream.Close()
						return
					}
					resp := zdnsutil.SetReply(new(dns.Msg), q)
					if err := resp.Pack(); err != nil {
						_ = stream.Close()
						return
					}
					_, _ = stream.Write(resp.Data)
					_ = stream.Close()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func TestDOQMutualAuth(t *testing.T) {
	ca := mintMatrixCA(t)
	addr := startDOQMTLSStub(t, ca)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, noProxy, 5*time.Second)
	defer c.Close()
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client certificate satisfies the upstream", func(t *testing.T) {
		resp, err := c.ExecuteQUIC(context.Background(), query, matrixUpstream(addr, config.ProtoQUIC, ca, true))
		if err != nil {
			t.Fatalf("DoQ exchange with client certificate failed: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		if _, err := c.ExecuteQUIC(context.Background(), query, matrixUpstream(addr, config.ProtoQUIC, ca, false)); err == nil {
			t.Fatal("DoQ exchange without a client certificate accepted")
		}
	})
}

// startDOHMTLSStub serves RFC 8484 GET exchanges on an eTLS HTTPS listener
// that requires and verifies a client certificate against caPool.
func startDOHMTLSStub(t *testing.T, ca *matrixCA) string {
	t.Helper()
	cert, key := newSelfSignedCert(t)
	eCert := eTLS.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
	tlsCfg := &eTLS.Config{
		Certificates: []eTLS.Certificate{eCert},
		MinVersion:   eTLS.VersionTLS13,
		ClientAuth:   eTLS.RequireAndVerifyClientCert,
		ClientCAs:    ca.caPool,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	eLn := eTLS.NewListener(ln, tlsCfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil {
			http.Error(w, "bad dns param", http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		q.Data = append([]byte{0, 0}, wire...)
		if err := q.Unpack(); err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := zdnsutil.SetReply(new(dns.Msg), q)
		if err := resp.Pack(); err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		// RFC 8484 payload is the BARE message — Msg.Data's prefix is a
		// TCP-ism the DoH client re-frames itself.
		_, _ = w.Write(resp.Data[dns.MsgPrefixSize:])
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(eLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String() + "/dns-query"
}

func TestDOHMutualAuth(t *testing.T) {
	ca := mintMatrixCA(t)
	url := startDOHMTLSStub(t, ca)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, noProxy, 5*time.Second)
	defer c.Close()
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client certificate satisfies the upstream", func(t *testing.T) {
		resp, err := c.ExecuteHTTPS(context.Background(), query, matrixUpstream(url, config.ProtoHTTPS, ca, true))
		if err != nil {
			t.Fatalf("DoH exchange with client certificate failed: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		// A fresh Client: the positive run cached its (cert-carrying)
		// transport under the same endpoint key — production upstreams
		// sharing an endpoint share that transport deliberately.
		fresh := New(base, base, nil, nil, nil, nil, nil, noProxy, 5*time.Second)
		defer fresh.Close()
		if _, err := fresh.ExecuteHTTPS(context.Background(), query, matrixUpstream(url, config.ProtoHTTPS, ca, false)); err == nil {
			t.Fatal("DoH exchange without a client certificate accepted")
		}
	})
}

// startDTLSMTLSStub serves bare-record DTLS exchanges on a loopback listener
// that requires and verifies a client certificate against caPool.
func startDTLSMTLSStub(t *testing.T, ca *matrixCA) string {
	t.Helper()
	cert, key := newSelfSignedCert(t)
	listener, err := dtls.ListenAddr("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		dtls.WithCertificates(stdtls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}),
		dtls.WithClientAuth(dtls.RequireAndVerifyClientCert),
		dtls.WithClientCAs(ca.caPool))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 2+dns.MaxMsgSize)
				n, err := conn.Read(buf[dns.MsgPrefixSize:])
				if err != nil {
					return
				}
				frame := zdnsutil.FrameDTLSRecord(buf, n)
				if frame == nil {
					return
				}
				q := new(dns.Msg)
				q.Data = append([]byte{}, frame...)
				if err := q.Unpack(); err != nil {
					return
				}
				resp := zdnsutil.SetReply(new(dns.Msg), q)
				if err := resp.Pack(); err != nil {
					return
				}
				_, _ = conn.Write(resp.Data[dns.MsgPrefixSize:])
			}()
		}
	}()
	return listener.Addr().String()
}

func TestDTLSMutualAuth(t *testing.T) {
	ca := mintMatrixCA(t)
	addr := startDTLSMTLSStub(t, ca)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	c := New(nil, nil, nil, nil, nil, nil, nil, noProxy, 5*time.Second)
	defer c.Close()
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client certificate satisfies the upstream", func(t *testing.T) {
		resp, err := c.ExecuteDTLS(context.Background(), query, matrixUpstream(addr, config.ProtoDTLS, ca, true))
		if err != nil {
			t.Fatalf("DTLS exchange with client certificate failed: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		if _, err := c.ExecuteDTLS(context.Background(), query, matrixUpstream(addr, config.ProtoDTLS, ca, false)); err == nil {
			t.Fatal("DTLS exchange without a client certificate accepted")
		}
	})
}

// TestJSONAPIUpstreamMTLS pins the json upstream line's client-certificate
// inheritance: the JSON API client rides the DoH eTLS client, whose config
// carries upstreams[].client_cert — an mTLS-demanding JSON endpoint accepts
// the exchange with the certificate and refuses without it.
func TestJSONAPIUpstreamMTLS(t *testing.T) {
	ca := mintMatrixCA(t)
	capture := make(chan *stdtls.ConnectionState, 4)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capture <- r.TLS
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"}]}`))
	})
	upstream := httptest.NewUnstartedServer(handler)
	upstream.TLS = &stdtls.Config{
		Certificates: []stdtls.Certificate{matrixServerCert(t)},
		ClientAuth:   stdtls.RequireAndVerifyClientCert,
		ClientCAs:    ca.caPool,
		MinVersion:   stdtls.VersionTLS13,
	}
	upstream.StartTLS()
	defer upstream.Close()

	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client certificate satisfies the upstream", func(t *testing.T) {
		server := matrixUpstream(upstream.URL+"/resolve", config.ProtoJSON, ca, true)
		resp, err := c.ExecuteJSONAPI(context.Background(), msg, server)
		if err != nil {
			t.Fatalf("JSON API exchange with client certificate failed: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
		cs := <-capture
		if len(cs.PeerCertificates) == 0 {
			t.Fatal("server saw no client certificate")
		}
		if got := cs.PeerCertificates[0].DNSNames; len(got) != 1 || got[0] != "zjdns.clients.test" {
			t.Fatalf("client certificate SAN = %v, want [zjdns.clients.test]", got)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		// A fresh Client: the positive run cached its (cert-carrying)
		// transport under the same endpoint key — production upstreams
		// sharing an endpoint share that transport deliberately.
		fresh := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
		if _, err := fresh.ExecuteJSONAPI(context.Background(), msg, matrixUpstream(upstream.URL+"/resolve", config.ProtoJSON, ca, false)); err == nil {
			t.Fatal("JSON API exchange without a client certificate accepted")
		}
	})
}

// matrixServerCert mints the matrix rigs' server leaf as an stdtls
// certificate (self-signed, SAN dns.example.org + loopback).
func matrixServerCert(t *testing.T) stdtls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "dns.example.org"},
		DNSNames:     []string{"dns.example.org"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

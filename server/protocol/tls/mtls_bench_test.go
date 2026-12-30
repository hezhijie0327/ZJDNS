// Handshake-cost attribution for inbound mTLS (AUDIT.md §4.8): per-op is
// one full DoT handshake against a self-signed server — the mTLS variant
// additionally carries the CertificateRequest + client Certificate +
// CertificateVerify flights and the CA chain verification, the only cost
// mTLS adds (the query path never re-verified; a resumed session
// re-verifies the restored chain inside the handshake too).

package tls

import (
	"net"
	"testing"
	"time"
	"zjdns/config"

	stdtls "crypto/tls"
	eTLS "gitlab.com/go-extension/tls"
)

func benchDOTHandshake(b *testing.B, clientCA bool) {
	b.Helper()
	const domain = "bench.example.org"
	fx := mintMTLSFixture(&testing.T{}, domain, "alice")

	eCert, err := generateSelfSignedCert(domain)
	if err != nil {
		b.Fatalf("server certificate: %v", err)
	}
	cfg := &eTLS.Config{
		Certificates: []eTLS.Certificate{eCert},
		MinVersion:   eTLS.VersionTLS12,
	}
	if clientCA {
		pool, err := config.StdClientCAPool(fx.caFile)
		if err != nil {
			b.Fatalf("client CA pool: %v", err)
		}
		cfg.ClientAuth = eTLS.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				cc := eTLS.Server(c, cfg)
				_ = cc.Handshake() // _ = handshake errors surface through the client's Dial failure
				_ = cc.Close()
			}()
		}
	}()
	b.Cleanup(func() { _ = ln.Close() })
	addr := ln.Addr().String()

	b.ResetTimer()
	for range b.N {
		conn, err := stdtls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &stdtls.Config{ //nolint:gosec // self-signed test server
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test server
			ServerName:         domain,
			MinVersion:         stdtls.VersionTLS13,
			Certificates:       []stdtls.Certificate{fx.clientCert},
		})
		if err != nil {
			b.Fatalf("handshake: %v", err)
		}
		_ = conn.Close()
	}
	b.StopTimer()
}

func BenchmarkDoTHandshakePlain(b *testing.B) {
	benchDOTHandshake(b, false)
}

func BenchmarkDoTHandshakeMutualTLS(b *testing.B) {
	benchDOTHandshake(b, true)
}

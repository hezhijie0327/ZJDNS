package tls

import (
	"bytes"
	"errors"
	"testing"
	"time"
	"zjdns/config"

	eTLS "gitlab.com/go-extension/tls"
)

// errEchoCorrupted reports an echo record whose decrypted bytes differ from
// what was sealed.
var errEchoCorrupted = errors.New("echo payload corrupted")

// TestUpstreamClientNegotiatesAEGIS: the production upstream client config
// must complete a handshake against a server that accepts only an AEGIS
// suite, and the sealed connection must carry application data both ways —
// the live seal/open exercise for the AEGIS AEAD (RFC 10032) underneath the
// eTLS suites.  The 2026-12-26 aegis float restructured the finalize path
// (bit-length arithmetic moved inside; arithmetic-identical on 64-bit), and
// this test is the regression pin that the suites still negotiate and
// protect records after such floats.  TCP loopback rather than net.Pipe —
// the synchronous pipe deadlocks the TLS 1.3 flight.
func TestUpstreamClientNegotiatesAEGIS(t *testing.T) {
	c := &Client{}
	upstream := &config.UpstreamServer{
		Address:       "127.0.0.1:853",
		ServerName:    "upstream-sm-test.local",
		SkipTLSVerify: true, // self-signed test certificate
	}

	for _, suite := range []uint16{eTLS.TLS_AEGIS_128L_SHA256, eTLS.TLS_AEGIS_256_SHA512} {
		t.Run(eTLS.CipherSuiteName(suite), func(t *testing.T) {
			serverCfg := &eTLS.Config{
				MinVersion:   eTLS.VersionTLS13,
				CipherSuites: []uint16{suite},
				Certificates: []eTLS.Certificate{selfSignedETLSCert(t)},
			}
			ln, err := eTLS.Listen("tcp", "127.0.0.1:0", serverCfg)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()

			srvErr := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				if err := conn.(*eTLS.Conn).Handshake(); err != nil {
					srvErr <- err
					return
				}
				// Echo one application record: client→server seal (Read
				// unseals), server→client seal (Write seals) — both AEAD
				// directions through the AEGIS record protection.
				buf := make([]byte, 16)
				if _, err := conn.Read(buf); err != nil {
					srvErr <- err
					return
				}
				_, werr := conn.Write(buf)
				srvErr <- werr
			}()

			client, err := eTLS.Dial("tcp", ln.Addr().String(), c.eTLSClientConfig(upstream))
			if err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			state := client.ConnectionState()
			if state.CipherSuite != suite {
				_ = client.Close()
				t.Fatalf("cipher = %s, want %s", eTLS.CipherSuiteName(state.CipherSuite), eTLS.CipherSuiteName(suite))
			}
			// Client→server seal, then the server's sealed echo.  The
			// client writes first: the server goroutine only reports
			// through srvErr after its echo write, which needs this
			// data — reading srvErr first would deadlock both sides.
			if _, err := client.Write(bytes.Repeat([]byte{0xA5}, 16)); err != nil {
				_ = client.Close()
				t.Fatalf("client write: %v", err)
			}
			done := make(chan error, 1)
			go func() {
				buf := make([]byte, 16)
				n, err := client.Read(buf)
				if err != nil {
					done <- err
					return
				}
				if !bytes.Equal(buf[:n], bytes.Repeat([]byte{0xA5}, n)) {
					done <- errEchoCorrupted
					return
				}
				done <- nil
			}()
			select {
			case err := <-done:
				if err != nil {
					_ = client.Close()
					t.Fatalf("client read echo: %v", err)
				}
			case <-time.After(5 * time.Second):
				_ = client.Close()
				t.Fatal("echo round trip timed out")
			}
			if err := <-srvErr; err != nil {
				_ = client.Close()
				t.Fatalf("server side failed: %v", err)
			}
			_ = client.Close()
		})
	}
}

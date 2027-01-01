package tls

import (
	"strings"
	"testing"
	"time"
	zdnsutil "zjdns/internal/dnsutil"

	eTLS "gitlab.com/go-extension/tls"
	"gitlab.com/go-extension/tlsfinger"
)

// firefox161JA3 is the string tlsfinger documents for its Firefox 161
// preset (finger_firefox_161.go).  tlsfinger captures it without a
// ServerName, so the SNI extension (type 0) is not in it; a real Firefox
// always sends SNI as its first extension.
const firefox161JA3 = "772,4865-4867-4866-49195-49199-52393-52392-49196-49200-49171-49172-156-157-47-53,23-65281-10-11-35-16-5-34-18-51-43-13-45-28-27-65037,4588-29-23-24-25,0"

// TestClientHelloJA3MatchesPreset proves the handshake log reads the same
// hello a fingerprint library records: the Firefox preset from tlsfinger
// connects to a production base config, and the server-side JA3 must equal
// the string tlsfinger documents for that preset — so an operator can take
// the logged line and look the client up.  With a ServerName the hello
// carries SNI first, exactly where Firefox puts it.
func TestClientHelloJA3MatchesPreset(t *testing.T) {
	tests := []struct {
		name, serverName, want string
	}{
		{"as tlsfinger captures it", "", firefox161JA3},
		{"with SNI", "rfc8998.test", strings.Replace(firefox161JA3, ",23-65281", ",0-23-65281", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newRFC8998Server(t)
			ja3 := make(chan string, 1)
			cfg := srv.baseTLSConfig.Clone()
			cfg.NextProtos = []string{"h2", "http/1.1"}
			cfg.GetConfigForClient = func(info *eTLS.ClientHelloInfo) (*eTLS.Config, error) {
				ja3 <- zdnsutil.ClientHelloJA3(info)
				return nil, nil //nolint:nilnil // GetConfigForClient's contract: a nil config keeps the listener's
			}
			ln, err := eTLS.Listen("tcp", "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				tlsConn := conn.(*eTLS.Conn)
				_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = tlsConn.Handshake()
				_ = tlsConn.Close()
			}()

			client := tlsfinger.Finger_Firefox.Clone()
			client.InsecureSkipVerify = true //nolint:gosec // G402: the test server is self-signed
			client.ServerName = tt.serverName
			cli, err := eTLS.Dial("tcp", ln.Addr().String(), client)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = cli.Close() }()
			if err := cli.Handshake(); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			select {
			case got := <-ja3:
				if got != tt.want {
					t.Errorf("server-side JA3 of the Firefox preset:\n got %s\nwant %s", got, tt.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("GetConfigForClient never ran")
			}
		})
	}
}

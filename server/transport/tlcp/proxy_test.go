package tlcp

import (
	"context"
	"net"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/testsocks5"
	proxy "zjdns/server/proxy"
	"zjdns/server/proxy/socks5"

	"gitee.com/Trisia/gotlcp/tlcp"
)

// TestDialTLCPConnViaSOCKS5 pins the TLCP proxy branch: the TCP connection
// dials through the upstream's SOCKS5 proxy (CONNECT) before any TLCP
// handshake runs.  The dial target is a plain listener (it never answers
// the GM handshake), so the test asserts the PROXY leg — a CONNECT hit with
// a handshake-class failure proves the connection traversed the proxy.
func TestDialTLCPConnViaSOCKS5(t *testing.T) {
	px := testsocks5.Start(t)
	dialer, err := socks5.New("socks5://"+px.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })

	// A silent TCP sink: accepts and holds, so the subsequent TLCP
	// handshake times out inside the dialer's budget.
	sink, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sink listen: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	go func() {
		for {
			conn, err := sink.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	dialerTimeout := 2 * time.Second
	c := New(func(*config.UpstreamServer) proxy.Dialer { return dialer }, dialerTimeout)
	// The GM handshake against a silent sink has no internal bound — the
	// ctx deadline ends it after the proxy CONNECT + dial have (by then)
	// demonstrably happened.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = c.dialTLCPConn(ctx, sink.Addr().String(), tlcpTestConfig(), dialer)
	if err == nil {
		t.Fatal("dialTLCPConn against a silent sink must fail at the handshake")
	}
	if hits := px.ConnectHits(); hits != 1 {
		t.Fatalf("socks5 CONNECT hits = %d, want 1 (the TCP leg dialed through the proxy)", hits)
	}
}

// tlcpTestConfig builds the minimal client-side TLCP config the dial path
// takes before the handshake.
func tlcpTestConfig() *tlcp.Config {
	return &tlcp.Config{}
}

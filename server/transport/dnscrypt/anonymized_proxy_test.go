package dnscrypt

import (
	"context"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/testsocks5"
	proxy "zjdns/server/proxy"
	"zjdns/server/proxy/socks5"
)

// TestAnonymizedDNSCryptViaSOCKS5 pins the anonymized-relay × SOCKS5
// combination: the relay hop dials through the upstream's proxy (UDP
// ASSOCIATE — the relay route is UDP by design), and the exchange completes
// end to end.  The proxy hit counter proves the traffic actually traversed
// it; the relay hit counter proves the anonymized path stayed in the loop.
func TestAnonymizedDNSCryptViaSOCKS5(t *testing.T) {
	_, stamp := startTestDNSCryptServer(t)
	relayAddr, relayHits, _ := startTestAnonymizedRelay(t)
	px := testsocks5.Start(t)

	dialer, err := socks5.New("socks5://"+px.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	t.Cleanup(func() { _ = dialer.Close() })
	c := New(func(*config.UpstreamServer) proxy.Dialer { return dialer })

	server := &config.UpstreamServer{
		Address:         stamp,
		Protocol:        config.ProtoDNSCrypt,
		AnonymizedRelay: relayAddr,
		Proxy:           px.Addr(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err != nil {
		t.Fatalf("anonymized UDP via socks5: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	if got := relayHits(); got != 2 {
		t.Fatalf("relay saw %d exchanges, want 2 (cert probe, query)", got)
	}
	if hits := px.AssocHits(); hits < 1 {
		t.Fatalf("socks5 UDP ASSOCIATE hits = %d, want ≥ 1 (relay hop dials through the proxy)", hits)
	}
}

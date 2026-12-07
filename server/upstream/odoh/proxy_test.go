package odoh

import (
	"context"
	"net"
	"net/http"
	httptest "net/http/httptest"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/testsocks5"
	"zjdns/server/upstream/socks5"

	dnsutil "codeberg.org/miekg/dns/dnsutil"

	"codeberg.org/miekg/dns"
	stdtls "crypto/tls"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestExecuteViaSOCKS5 pins the odoh (TLS family) proxy path: the config
// discovery GET and the sealed query POST both dial through the upstream's
// SOCKS5 proxy — the answer arriving is not enough, the hit counters must
// prove the traffic traversed the proxy.
func TestExecuteViaSOCKS5(t *testing.T) {
	stub := newODoHTargetStub(t)
	srv := httptest.NewTLSServer(stub.mux())
	defer srv.Close()
	proxy := testsocks5.Start(t)

	d, err := socks5.New("socks5://"+proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	c := New(Config{
		HopFor: func(*config.UpstreamServer) HopBuilder {
			return func(*Endpoint) Transport {
				return Transport{NewClient: func(_, _ string) *http.Client {
					return &http.Client{
						Timeout: 10 * time.Second,
						Transport: &http.Transport{
							DialContext:       d.DialContext,
							ForceAttemptHTTP2: true,
							TLSClientConfig:   &stdtls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: in-process httptest stub serves a self-signed certificate
						},
					}
				}}
			}
		},
	})

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
		Proxy:         proxy.Addr(),
	})
	if err != nil {
		t.Fatalf("Execute via socks5: %v", err)
	}
	if !out.Response || len(out.Question) != 1 || out.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected response: response=%v question=%+v", out.Response, out.Question)
	}
	if hits := proxy.ConnectHits(); hits < 2 {
		t.Fatalf("socks5 CONNECT hits = %d, want ≥ 2 (configs GET + sealed POST both through the proxy)", hits)
	}
}

// TestExecuteODOH3ViaSOCKS5 pins the odoh3 (HTTP/3 family) proxy path: the
// QUIC connections dial through the proxy's UDP ASSOCIATE relay.
func TestExecuteODOH3ViaSOCKS5(t *testing.T) {
	stub := newODoHTargetStub(t)
	addr := newODoHH3Server(t, stub.mux())
	proxy := testsocks5.Start(t)

	d, err := socks5.New("socks5://"+proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	c := New(Config{
		HopFor: func(*config.UpstreamServer) HopBuilder {
			return func(*Endpoint) Transport {
				return Transport{NewClient: func(host, _ string) *http.Client {
					h3t := &http3.Transport{
						//nolint:gosec // G402: in-process QUIC stub serves a self-signed certificate
						TLSClientConfig: &stdtls.Config{InsecureSkipVerify: true},
						Dial: func(ctx context.Context, addr string, tlsCfg *stdtls.Config, cfg *quic.Config) (*quic.Conn, error) {
							pconn, perr := d.ListenPacket(ctx)
							if perr != nil {
								return nil, perr
							}
							return quic.DialEarly(ctx, pconn, resolveUDP(t, addr), tlsCfg, cfg)
						},
					}
					return &http.Client{Timeout: 10 * time.Second, Transport: h3t}
				}}
			}
		},
	})

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       "https://" + addr + "/dns-query",
		Protocol:      config.ProtoODOH3,
		SkipTLSVerify: true,
		Proxy:         proxy.Addr(),
	})
	if err != nil {
		t.Fatalf("Execute (odoh3) via socks5: %v", err)
	}
	if !out.Response || len(out.Question) != 1 {
		t.Fatalf("unexpected response: response=%v question=%+v", out.Response, out.Question)
	}
	if hits := proxy.AssocHits(); hits < 1 {
		t.Fatalf("socks5 UDP ASSOCIATE hits = %d, want ≥ 1 (QUIC dials through the proxy relay)", hits)
	}
}

// resolveUDP resolves a host:port the test knows is an IP:port literal.
func resolveUDP(t *testing.T, addr string) *net.UDPAddr {
	t.Helper()
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatalf("resolve %s: %v", addr, err)
	}
	return udpAddr
}

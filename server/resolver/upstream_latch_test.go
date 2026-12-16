package resolver

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// errDeadUpstream is the dead server's scripted failure.
var errDeadUpstream = errors.New("dead upstream")

// nsReplyAAfterCount answers NOERROR with a single A record after a delay,
// counting the dials.
func nsReplyAAfterCount(count *atomic.Int32, delay time.Duration, ip string) nsScriptHandler {
	return func(ctx context.Context, msg *dns.Msg) *transport.Result {
		count.Add(1)
		select {
		case <-time.After(delay):
			res := nsReply(msg, dns.RcodeSuccess)
			res.Response.Answer = []dns.RR{&dns.A{
				Hdr:  dns.Header{Name: msg.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
				Addr: netip.MustParseAddr(ip),
			}}
			return res
		case <-ctx.Done():
			return &transport.Result{Error: ctx.Err()}
		}
	}
}

// TestQueryUpstream_FailureLatchSkipsDeadServer is the A10-5 red test: after
// DefaultUpstreamFailureThreshold consecutive failures a dead upstream is
// skipped by the fan-out (no dial at all) while a healthy primary serves;
// the cooldown expiry retries it so it heals without a restart, and an
// answered exchange clears the latch.
func TestQueryUpstream_FailureLatchSkipsDeadServer(t *testing.T) {
	deadDials := &atomic.Int32{}
	healthyDials := &atomic.Int32{}
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.9:53": func(_ context.Context, msg *dns.Msg) *transport.Result {
			deadDials.Add(1)
			return &transport.Result{Error: errDeadUpstream}
		},
		"10.0.0.1:53": nsReplyAAfterCount(healthyDials, 5*time.Millisecond, "192.0.2.1"),
	}}
	r := newTestResolver(client)
	r.ConfigureServers([]config.UpstreamServer{
		{Address: "10.0.0.9:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
	})

	// N consecutive failures arm the cooldown — each query dials the dead
	// server exactly once while the healthy one answers.
	for range config.DefaultUpstreamFailureThreshold {
		qr := r.Query(t.Context(), Question{Name: "latch.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil {
			t.Fatalf("unexpected error while latching: %v", qr.Err)
		}
	}
	if got := deadDials.Load(); got != int32(config.DefaultUpstreamFailureThreshold) {
		t.Fatalf("dead server dialed %d times during latching, want %d", got, config.DefaultUpstreamFailureThreshold)
	}

	// While the cooldown holds, the fan-out must not dial the dead server.
	before := deadDials.Load()
	beforeHealthy := healthyDials.Load()
	qr := r.Query(t.Context(), Question{Name: "latch.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("unexpected error during cooldown: %v", qr.Err)
	}
	if deadDials.Load() != before {
		t.Fatalf("dead server dialed during its cooldown: %d → %d", before, deadDials.Load())
	}
	if healthyDials.Load() == beforeHealthy {
		t.Fatal("harness sanity: the healthy primary was not dialed either")
	}

	// Cooldown expiry: the latch releases and the server is retried.  Time
	// moves the window into the past — it never zeroes the field.
	r.failLatch.mu.Lock()
	for _, s := range r.failLatch.state {
		s.cooledUntil = log.NowUnix() - 1
	}
	r.failLatch.mu.Unlock()
	r.Query(t.Context(), Question{Name: "latch.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if deadDials.Load() == before {
		t.Fatal("the latched server was not retried after the cooldown expired")
	}

	// An answered exchange clears the latch: after a success the server is
	// dialed on the next query even before any cooldown logic runs.
	r.failLatch.recordFailure(&config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP})
	r.failLatch.recordSuccess(&config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP})
	if r.failLatch.cooling(&config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP}) {
		t.Fatal("recordSuccess left the server cooling")
	}
}

// TestUpstreamLatch_RearmsAfterExpiry pins the second half of the healing
// loop: the post-expiry probe is the retry, and when it fails the cooldown
// must arm again — a still-dead server costs one dial per cooldown window,
// not one per query for the rest of the outage.
func TestUpstreamLatch_RearmsAfterExpiry(t *testing.T) {
	l := newUpstreamLatch()
	server := &config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP}
	for range config.DefaultUpstreamFailureThreshold {
		l.recordFailure(server)
	}
	if !l.cooling(server) {
		t.Fatal("not cooling after the failure threshold")
	}

	// The window passes.
	l.mu.Lock()
	l.state[latchKey(server)].cooledUntil = log.NowUnix() - 1
	l.mu.Unlock()
	if l.cooling(server) {
		t.Fatal("still cooling after the window expired")
	}

	// The expiry probe fails: the cooldown arms again at once.
	l.recordFailure(server)
	if !l.cooling(server) {
		t.Fatal("cooldown not re-armed by the failed post-expiry probe")
	}
}

// TestUpstreamLatch_KeyIncludesProxy: the same server reached through two
// routes is two upstreams — a dead proxy's strikes must not latch the
// sibling that dials direct.
func TestUpstreamLatch_KeyIncludesProxy(t *testing.T) {
	l := newUpstreamLatch()
	direct := &config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP}
	proxied := &config.UpstreamServer{Address: "10.0.0.9:53", Protocol: config.ProtoUDP, Proxy: "socks5://127.0.0.1:1080"}
	for range config.DefaultUpstreamFailureThreshold {
		l.recordFailure(proxied)
	}
	if !l.cooling(proxied) {
		t.Fatal("the failing proxied upstream was not latched")
	}
	if l.cooling(direct) {
		t.Fatal("the direct sibling of a dead proxy was latched")
	}
}

package resolver

import (
	"context"
	"errors"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// hedgeTestResolver wires a resolver with a latency-ranked cache so the
// hedged wave order is deterministic under the rotation tie-break.
func hedgeTestResolver(t *testing.T, client UpstreamClient) *Resolver {
	r := newTestResolver(client)
	r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	return r
}

// hedgeServers builds a 4-primary fan-out with deterministic learned
// latencies: .1 fastest → .4 slowest.  The first wave is .1+.2; .3+.4 are
// hedged.
func hedgeServers() []config.UpstreamServer {
	return []config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.2:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.3:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.4:53", Protocol: config.ProtoUDP},
	}
}

func hedgeLatencies() map[string]int {
	return map[string]int{
		"10.0.0.1": 10,
		"10.0.0.2": 20,
		"10.0.0.3": 30,
		"10.0.0.4": 40,
	}
}

// TestQueryUpstream_HedgedWaveFiresAfterDelay verifies the held wave starts
// at the hedge delay when the first wave hangs: the answer must come from a
// hedged upstream shortly after DefaultUpstreamHedgeDelay, not wait out the
// hung first wave.
func TestQueryUpstream_HedgedWaveFiresAfterDelay(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": nsReplyAfter(2*time.Second, dns.RcodeSuccess), // wave 1 — hangs
		"10.0.0.2:53": nsReplyAfter(2*time.Second, dns.RcodeSuccess), // wave 1 — hangs
		"10.0.0.3:53": nsReplyAfter(10*time.Millisecond, dns.RcodeSuccess),
		"10.0.0.4:53": nsReplyAfter(2*time.Second, dns.RcodeSuccess),
	}}
	r := hedgeTestResolver(t, client)
	r.cache.UpdateLatencyBatch(hedgeLatencies())
	r.ConfigureServers(hedgeServers())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	qr := r.Query(ctx, Question{Name: "hedged.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	elapsed := time.Since(start)

	if qr.Err != nil {
		t.Fatalf("unexpected error: %v", qr.Err)
	}
	if qr.Server != "10.0.0.3:53" {
		t.Fatalf("winner = %s, want the hedged 10.0.0.3:53 (first wave hung)", qr.Server)
	}
	if elapsed >= 1*time.Second {
		t.Fatalf("hedged answer took %v, want well under the hung first wave's 2s", elapsed)
	}
}

// TestQueryUpstream_HedgedWaveFiresEarlyOnDeadFirstWave verifies the early
// fire: when the whole first wave exits without a result, the held wave
// must start immediately instead of waiting out DefaultUpstreamHedgeDelay.
func TestQueryUpstream_HedgedWaveFiresEarlyOnDeadFirstWave(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return &transport.Result{Error: errors.New("connection refused")}
		},
		"10.0.0.2:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return &transport.Result{Error: errors.New("connection refused")}
		},
		"10.0.0.3:53": nsReplyAfter(5*time.Millisecond, dns.RcodeSuccess),
		"10.0.0.4:53": nsReplyAfter(2*time.Second, dns.RcodeSuccess),
	}}
	r := hedgeTestResolver(t, client)
	r.cache.UpdateLatencyBatch(hedgeLatencies())
	r.ConfigureServers(hedgeServers())

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	qr := r.Query(ctx, Question{Name: "deadwave.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	elapsed := time.Since(start)

	if qr.Err != nil {
		t.Fatalf("unexpected error: %v", qr.Err)
	}
	if qr.Server != "10.0.0.3:53" {
		t.Fatalf("winner = %s, want 10.0.0.3:53", qr.Server)
	}
	if elapsed >= config.DefaultUpstreamHedgeDelay {
		t.Fatalf("early-fired answer took %v, want < the %v hedge delay (the held wave waited for the timer)", elapsed, config.DefaultUpstreamHedgeDelay)
	}
}

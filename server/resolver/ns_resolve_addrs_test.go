package resolver

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	transport "zjdns/server/transport"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// nsAuthAnswer builds an authoritative answer echoing the query's question.
func nsAuthAnswer(msg *dns.Msg, answer []dns.RR) *transport.Result {
	resp := zdnsutil.SetReply(new(dns.Msg), msg)
	resp.Authoritative = true
	resp.Answer = answer
	return &transport.Result{Response: resp}
}

// TestResolveNSAddressesConcurrent_UnusableFamilyDoesNotShortCircuit pins the
// fan-out's early exit on a single-family host: only a usable family counts an
// NS name as addressed.  An instant AAAA answer used to count its name, the
// ≥2-names early exit cancelled the sibling A walks still in flight, and the
// IPv4-only host was left with addresses the query-time family filter drops.
func TestResolveNSAddressesConcurrent_UnusableFamilyDoesNotShortCircuit(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if len(msg.Question) == 0 { // background DNSKEY prefetch
				return &transport.Result{Error: errors.New("unscripted questionless query")}
			}
			q := msg.Question[0]
			name := dnsutil.Fqdn(q.Header().Name)
			if dns.RRToType(q) == dns.TypeAAAA {
				return nsAuthAnswer(msg, []dns.RR{aaaaRec(name, "2001:db8::1")})
			}
			// The A walks answer only after both AAAA walks have returned.
			delay := 300 * time.Millisecond
			if name == "ns2.example.net." {
				delay = 400 * time.Millisecond
			}
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return &transport.Result{Error: ctx.Err()}
			}
			return nsAuthAnswer(msg, []dns.RR{aRec(name, map[string]string{
				"ns1.example.net.": "192.0.2.1",
				"ns2.example.net.": "192.0.2.2",
			}[name])})
		},
	}}
	r := newTestRecursive()
	r.resolver.queryClient = client
	// A real question on the wire: the fake answers by qname/qtype.
	r.resolver.buildMsg = func(question Question, _ *edns.ECSOption, _, _ bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(question.Name), question.Qtype)
	}
	r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	r.rootCache = []string{"10.0.0.1:53"}
	r.rootCacheTime = log.NowUnix()
	r.addressFamily = "ipv4"

	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.net."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns2.example.net."},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	got := r.resolveNSAddressesConcurrent(ctx, nsRecords, "www.example.com.", 0, false)
	for _, want := range []string{"192.0.2.1:53", "192.0.2.2:53"} {
		if !slices.Contains(got, want) {
			t.Fatalf("NS addresses = %v, want %s among them — the AAAA answers cancelled the A walks", got, want)
		}
	}
}

// TestResolveNSAddressesConcurrent_EarlyExitCancelsStragglers pins the
// ≥2-names early exit: once two NS names are addressed the fan-out returns
// without waiting for a hanging third name.  The exit cancels through the
// fan-out's own cancel — withEarlierTimeout returns a no-op cancel whenever
// the parent deadline already bounds the fan-out (always, under the walk's
// nested budgets), which silently disabled the exit: every cold delegation
// with a hanging NS name then paid the full NS flight budget.
func TestResolveNSAddressesConcurrent_EarlyExitCancelsStragglers(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if len(msg.Question) == 0 {
				return &transport.Result{Error: errors.New("unscripted questionless query")}
			}
			q := msg.Question[0]
			name := dnsutil.Fqdn(q.Header().Name)
			if dns.RRToType(q) != dns.TypeA {
				return nsReply(msg, dns.RcodeSuccess) // NODATA
			}
			switch name {
			case "ns1.example.net.":
				return nsAuthAnswer(msg, []dns.RR{aRec(name, "192.0.2.1")})
			case "ns2.example.net.":
				return nsAuthAnswer(msg, []dns.RR{aRec(name, "192.0.2.2")})
			default:
				return nsReplyAfter(10*time.Second, dns.RcodeSuccess)(ctx, msg) // never answers
			}
		},
	}}
	r := newTestRecursive()
	r.resolver.queryClient = client
	r.resolver.buildMsg = func(question Question, _ *edns.ECSOption, _, _ bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(question.Name), question.Qtype)
	}
	r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	r.rootCache = []string{"10.0.0.1:53"}
	r.rootCacheTime = log.NowUnix()

	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.net."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns2.example.net."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns3.hang.example.net."},
	}
	ctx, cancel := context.WithTimeout(t.Context(), config.DefaultRecursiveQueryTimeout)
	defer cancel()

	start := time.Now()
	got := r.resolveNSAddressesConcurrent(ctx, nsRecords, "www.example.com.", 0, false)
	elapsed := time.Since(start)

	if len(got) != 2 {
		t.Fatalf("NS addresses = %v, want the two resolved names only", got)
	}
	if elapsed > config.DefaultNSAddrFlightTimeout-500*time.Millisecond {
		t.Fatalf("fan-out ran %v — the early exit waited for the hanging NS name's flight budget", elapsed)
	}
}

// TestResolveNSAddresses_LatencyOrderSurvivesCollection pins the probe
// funnel's last consumer: the NS probes' latency samples must reach the
// walk's first batch.  The pre-fix path shuffled the merged address list
// unconditionally — the ranking was measured, EWMA'd, sorted per entry and
// then destroyed at the one point the fan-out consumes it, so the walk
// raced a random first batch forever and only the root set was ever
// latency-ranked.
func TestResolveNSAddresses_LatencyOrderSurvivesCollection(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if len(msg.Question) == 0 {
				return &transport.Result{Error: errors.New("unscripted questionless query")}
			}
			q := msg.Question[0]
			if dns.RRToType(q) != dns.TypeA {
				return nsReply(msg, dns.RcodeSuccess) // NODATA for AAAA
			}
			name := dnsutil.Fqdn(q.Header().Name)
			ip := map[string]string{
				"ns1.example.net.": "192.0.2.1",
				"ns2.example.net.": "192.0.2.3",
			}[name]
			return nsAuthAnswer(msg, []dns.RR{aRec(name, ip)})
		},
	}}
	r := newTestRecursive()
	r.resolver.queryClient = client
	r.resolver.buildMsg = func(question Question, _ *edns.ECSOption, _, _ bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(question.Name), question.Qtype)
	}
	r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	r.rootCache = []string{"10.0.0.1:53"}
	r.rootCacheTime = log.NowUnix()
	r.addressFamily = "ipv4"

	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.net."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns2.example.net."},
	}

	// 192.0.2.3 measured fastest; 192.0.2.1 slow but probed; both must sit
	// ahead of everything unprobed, fastest first.
	r.cache.UpdateLatency("192.0.2.3", 5)
	r.cache.UpdateLatency("192.0.2.1", 40)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()

	// The old path shuffles: a single draw places both probed addresses in
	// the first half only 1/6 of the time, so 12 clean passes are
	// essentially impossible under the shuffle ((1/6)^12 ≈ 5e-10).
	for range 12 {
		got := r.resolveNSAddressesConcurrent(ctx, nsRecords, "www.example.com.", 0, false)
		if len(got) < 2 || got[0] != "192.0.2.3:53" || got[1] != "192.0.2.1:53" {
			t.Fatalf("latency-probed order lost at the consumer: %v (want 192.0.2.3 first, 192.0.2.1 second)", got)
		}
	}
}

package resolver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/defense"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ── Scripted UpstreamClient for queryNameserversConcurrent tests ─────────────
// Each address gets its own handler so per-server timing (fast vs slow
// NXDOMAIN, racing NOERROR) can be scripted independently.

type nsScriptHandler func(ctx context.Context, msg *dns.Msg) *transport.Result

type fakeNSClient struct {
	mu       sync.Mutex
	handlers map[string]nsScriptHandler
}

// atomicBool is a tiny test helper: a channel-backed flag with a bounded wait.
// The channel is created at construction — set() and await() race across
// goroutines, so the channel must exist before either runs.
type atomicBool struct {
	ch chan struct{}
}

func (a *atomicBool) set() {
	select {
	case a.ch <- struct{}{}:
	default:
	}
}

func (a *atomicBool) await(timeout time.Duration) bool {
	select {
	case <-a.ch:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (f *fakeNSClient) ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result {
	f.mu.Lock()
	h, ok := f.handlers[server.Address]
	f.mu.Unlock()
	if !ok {
		return &transport.Result{Error: errors.New("unscripted address " + server.Address)}
	}
	return h(ctx, msg)
}

// nsReply builds an rcode response echoing the query's question (the
// responseEchoesQuestion gate rejects anything else).
func nsReply(msg *dns.Msg, rcode int) *transport.Result {
	resp := zdnsutil.SetReply(new(dns.Msg), msg)
	resp.Rcode = uint16(rcode) //nolint:gosec // G115: rcode — protocol-bounded uint16
	return &transport.Result{Response: resp}
}

// nsReplyAfter answers with the given rcode after a delay, or errors out when
// the context is canceled first (the caller's cancel propagation must abort
// stragglers).
func nsReplyAfter(delay time.Duration, rcode int) nsScriptHandler {
	return func(ctx context.Context, msg *dns.Msg) *transport.Result {
		select {
		case <-time.After(delay):
			return nsReply(msg, rcode)
		case <-ctx.Done():
			return &transport.Result{Error: ctx.Err()}
		}
	}
}

func newTestRecursiveNS(client UpstreamClient) *Recursive {
	return &Recursive{
		resolver: &Resolver{
			queryClient: client,
			buildMsg: func(question Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
				return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(question.Name), question.Qtype)
			},
		},
	}
}

// TestQueryNameservers_NXDOMAINEarlyReturn verifies that an all-NXDOMAIN level
// is served from the first collected NXDOMAIN instead of waiting for the
// slowest nameserver.  With the default 0 deferral window, a 10ms NXDOMAIN
// must win over a 2s-straggling peer (the old wait-all behaviour stretched
// every level to its slowest server's tail).
func TestQueryNameservers_NXDOMAINEarlyReturn(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": nsReplyAfter(10*time.Millisecond, dns.RcodeNameError),
		"10.0.0.2:53": nsReplyAfter(2*time.Second, dns.RcodeNameError),
	}}
	r := newTestRecursiveNS(client)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	resp, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53", "10.0.0.2:53"},
		Question{Name: "nonexistent.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		nil, false, "example.com.", &defense.Detector{}, false)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %v, want NXDOMAIN", resp)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("early NXDOMAIN return took %v, want < 500ms (waited for the slowest nameserver)", elapsed)
	}
}

// TestQueryNameservers_FastNOERRORNotDelayed verifies first-wins symmetry in
// the other direction: a fast NOERROR is served without waiting for a slow
// NXDOMAIN peer (the old wait-all delayed every level by its slowest server).
func TestQueryNameservers_FastNOERRORNotDelayed(t *testing.T) {
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": nsReplyAfter(10*time.Millisecond, dns.RcodeSuccess),
		"10.0.0.2:53": nsReplyAfter(2*time.Second, dns.RcodeNameError),
	}}
	r := newTestRecursiveNS(client)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	resp, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53", "10.0.0.2:53"},
		Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		nil, false, "example.com.", &defense.Detector{}, false)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("response = %v, want NOERROR", resp)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("fast NOERROR was delayed to %v, want < 500ms", elapsed)
	}
}

// TestQueryNameservers_SemaphoreDoesNotBlockLaunch verifies the launch-loop
// regression: a >6-server batch must not stall on the query cap (errgroup
// SetLimit made g.Go itself block, and the early-return wait loop sits after
// the launch loop — 6 fast NXDOMAINs were never served until the slowest
// queued slot freed, stretching the level to the full 3s timeout).  The
// explicit semaphore launches every goroutine immediately, so the first
// NXDOMAIN at 10ms must win over 9 timeout-stalling peers.
func TestQueryNameservers_SemaphoreDoesNotBlockLaunch(t *testing.T) {
	handlers := make(map[string]nsScriptHandler, 15)
	for i := range 6 {
		handlers[scriptAddr(i)] = nsReplyAfter(10*time.Millisecond, dns.RcodeNameError)
	}
	for i := 6; i < 15; i++ {
		handlers[scriptAddr(i)] = nsReplyAfter(3*time.Second, dns.RcodeNameError)
	}
	r := newTestRecursiveNS(&fakeNSClient{handlers: handlers})

	nameservers := make([]string, 0, 15)
	for i := range 15 {
		nameservers = append(nameservers, scriptAddr(i))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	resp, _, err := r.queryNameserversConcurrent(ctx, nameservers,
		Question{Name: "ias.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		nil, false, "example.com.", &defense.Detector{}, false)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %v, want NXDOMAIN", resp)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("launch loop stalled the level to %v, want < 500ms (semaphore must not block g.Go)", elapsed)
	}
}

// scriptAddr builds a 10.1.0.x test address (dotted-quad string without
// net.JoinHostPort so the fake client keying is deterministic).
func scriptAddr(i int) string {
	return "10.1.0." + scriptItoa(i) + ":53"
}

// TestQueryNameservers_MQTypeRetryRootCancelPropagation pins the RFC 10029
// fallback retry's context parentage: the retry keeps a fresh 3s budget and
// ignores the level's own cancel, but is parented on the ROOT context — a
// client disconnect must still abort it (WithoutCancel(queryCtx) cut every
// cancel chain, so each in-flight MQQUERY worker re-queried authorities for
// its full 3s budget after the client hung up).
func TestQueryNameservers_MQTypeRetryRootCancelPropagation(t *testing.T) {
	retryStarted := &atomicBool{ch: make(chan struct{}, 1)}
	retryAborted := make(chan time.Duration, 1)
	var calls atomic.Int32
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if calls.Add(1) == 1 {
				// First attempt carries MQQUERY — refuse it (authority
				// rejecting the unknown EDNS option, RFC 10029 §3.5).
				return nsReply(msg, dns.RcodeRefused)
			}
			// Optionless retry: park until its context dies and report how
			// long that took.
			retryStarted.set()
			start := time.Now()
			<-ctx.Done()
			retryAborted <- time.Since(start)
			return &transport.Result{Error: ctx.Err()}
		},
	}}
	r := newTestRecursiveNS(client)
	r.mqtype = []uint16{dns.TypeAAAA}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53"},
			Question{Name: "mqretry.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
			nil, false, "example.com.", &defense.Detector{}, false)
	}()

	if !retryStarted.await(2 * time.Second) {
		cancel()
		t.Fatal("optionless retry never started after the refused MQQUERY attempt")
	}
	cancel()
	select {
	case elapsed := <-retryAborted:
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("retry outlived the root cancel by %v — client disconnect did not propagate into the retry", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("retry never aborted — root cancel did not reach it")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("queryNameserversConcurrent did not return after cancel")
	}
}

func scriptItoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

// ── probeTLDForPoison: concurrent fan-out verdicts ───────────────────────────

// TestProbeTLDForPoison_AnyPoisonedWins verifies the concurrent probe
// semantics: any peer's A/AAAA answer forces TCP, and a slow peer must not
// stall the verdict beyond the probe timeout.
func TestProbeTLDForPoison_AnyPoisonedWins(t *testing.T) {
	qname := "www.example.com."
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return nsReply(msg, dns.RcodeSuccess) // clean — no answer records
		},
		"10.0.0.2:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			resp := zdnsutil.SetReply(new(dns.Msg), msg)
			resp.Answer = append(resp.Answer, aRec(qname, "93.46.8.89")) // GFW blackhole injection
			return &transport.Result{Response: resp}
		},
		"10.0.0.3:53": nsReplyAfter(5*time.Second, dns.RcodeSuccess), // slow peer — bounded by probe timeout
	}}
	r := newTestRecursiveNS(client)
	r.poisonguard = true
	r.resolver.validator = &Validator{Poisonguard: &defense.Detector{}}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	start := time.Now()
	poisoned := r.probeTLDForPoison(ctx, []string{"10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53"}, qname)
	if !poisoned {
		t.Fatal("probe must detect the injected A record from the poisoned peer")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("probe took %v, want < 2s (bounded by DefaultPoisonProbeTimeout)", elapsed)
	}
}

// TestProbeTLDForPoison_AllClean verifies the negative case: no A/AAAA from
// any peer means no injection.
func TestProbeTLDForPoison_AllClean(t *testing.T) {
	qname := "www.example.com."
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return nsReply(msg, dns.RcodeSuccess)
		},
		"10.0.0.2:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return nsReply(msg, dns.RcodeSuccess)
		},
	}}
	r := newTestRecursiveNS(client)
	r.poisonguard = true
	r.resolver.validator = &Validator{Poisonguard: &defense.Detector{}}

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if r.probeTLDForPoison(ctx, []string{"10.0.0.1:53", "10.0.0.2:53"}, qname) {
		t.Fatal("clean probes must not force TCP")
	}
}

// TestQueryNameservers_StragglerCanceled verifies that returning early (win or
// deferral expiry) cancels the batch so slow stragglers abort instead of
// pinning their pooled messages.
func TestQueryNameservers_StragglerCanceled(t *testing.T) {
	stragglerCanceled := &atomicBool{ch: make(chan struct{}, 1)}
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": nsReplyAfter(10*time.Millisecond, dns.RcodeNameError),
		"10.0.0.2:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			select {
			case <-ctx.Done():
				stragglerCanceled.set()
				return &transport.Result{Error: ctx.Err()}
			case <-time.After(5 * time.Second):
				return nsReply(msg, dns.RcodeSuccess)
			}
		},
	}}
	r := newTestRecursiveNS(client)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resp, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53", "10.0.0.2:53"},
		Question{Name: "nonexistent.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		nil, false, "example.com.", &defense.Detector{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %v, want NXDOMAIN", resp)
	}
	// The early return must propagate cancel() so the straggler exits on the
	// context instead of running out its scripted delay.
	if !stragglerCanceled.await(2 * time.Second) {
		t.Fatal("straggler was not canceled after the early NXDOMAIN return")
	}
}

// ── Address-family filtering (operator-configured) ───────────────────────────

func TestFamilyFiltered(t *testing.T) {
	cases := []struct {
		host   string
		keepV4 bool
		keepV6 bool
		want   bool
		desc   string
	}{
		{"1.2.3.4", true, true, false, "v4 kept in dual mode"},
		{"1.2.3.4", true, false, false, "v4 kept in v4 mode"},
		{"1.2.3.4", false, true, true, "v4 filtered in v6 mode"},
		{"[2001:db8::1]", true, true, false, "v6 kept in dual mode"},
		{"[2001:db8::1]", false, true, false, "v6 kept in v6 mode"},
		{"[2001:db8::1]", true, false, true, "v6 filtered in v4 mode"},
		{"[::ffff:1.2.3.4]", false, true, true, "v4-mapped v6 filtered in v6 mode (v4 semantics)"},
		{"dns.example.com", false, false, false, "hostname never filtered"},
		{"", false, false, false, "empty host kept defensively"},
	}
	for _, c := range cases {
		if got := familyFiltered(c.host, c.keepV4, c.keepV6); got != c.want {
			t.Errorf("%s (%s, keepV4=%v, keepV6=%v): got %v, want %v", c.desc, c.host, c.keepV4, c.keepV6, got, c.want)
		}
	}
}

// TestFilterByFamily_Policies verifies the operator-configured family
// policies: "dual" keeps everything, "ipv4" drops IPv6, "ipv6" drops IPv4,
// unknown values behave as dual (defensive).
func TestFilterByFamily_Policies(t *testing.T) {
	addrs := []string{"1.2.3.4:53", "[2001:db8::1]:53", "ns.example.com:53"}

	got := filterByFamily(addrs, "dual")
	if len(got) != 3 {
		t.Fatalf("dual: got %d addresses, want all 3", len(got))
	}
	got = filterByFamily(addrs, "ipv4")
	if len(got) != 2 || got[0] != "1.2.3.4:53" || got[1] != "ns.example.com:53" {
		t.Fatalf("ipv4: got %v, want [1.2.3.4:53 ns.example.com:53]", got)
	}
	got = filterByFamily(addrs, "ipv6")
	if len(got) != 2 || got[0] != "[2001:db8::1]:53" || got[1] != "ns.example.com:53" {
		t.Fatalf("ipv6: got %v, want [[2001:db8::1]:53 ns.example.com:53]", got)
	}
	got = filterByFamily(addrs, "bogus")
	if len(got) != 3 {
		t.Fatalf("unknown value: got %d addresses, want all 3 (defensive dual)", len(got))
	}
}

// TestQueryNameserversConcurrent_WidenBeyondFirstBatch verifies batched
// fan-out: the latency-ranked first DefaultFanoutFirstBatch authorities all
// fail instantly, so the answer can only arrive via the widened remainder
// after DefaultFanoutWidenDelay — the walk must still succeed.
func TestQueryNameserversConcurrent_WidenBeyondFirstBatch(t *testing.T) {
	handler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Answer = append(resp.Answer, aRec("widen.test.", "192.0.2.1"))
		return &transport.Result{Response: resp}
	}
	fail := func(context.Context, *dns.Msg) *transport.Result {
		return &transport.Result{Error: errors.New("unreachable")}
	}
	handlers := map[string]nsScriptHandler{}
	servers := make([]string, 0, config.DefaultFanoutFirstBatch+2)
	// First-batch positions fail; the widened tail answers.
	for i := range config.DefaultFanoutFirstBatch + 2 {
		addr := fmt.Sprintf("10.7.0.%d:53", i+1)
		servers = append(servers, addr)
		if i < config.DefaultFanoutFirstBatch {
			handlers[addr] = fail
		} else {
			handlers[addr] = handler
		}
	}
	r := newPrefetchTestRecursive(&fakeNSClient{handlers: handlers})

	start := time.Now()
	resp, _, err := r.queryNameserversConcurrent(t.Context(), servers,
		Question{Name: "widen.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil, false, "test.", &defense.Detector{}, false)
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	if len(resp.Answer) == 0 {
		t.Fatal("no answer from the widened remainder")
	}
	// The widen delay must have elapsed (the batch could not answer).
	if elapsed := time.Since(start); elapsed < config.DefaultFanoutWidenDelay {
		t.Fatalf("answered in %v — before the widen could fire (batch was all-fail)", elapsed)
	}
}

// A worker that already holds a NOERROR response must not have it stranded
// in the result channel when the caller's context is canceled: the wait
// loop breaks on ctx.Done, and without waiting for the errgroup a send
// landing right after its single drain is orphaned (the pooled message
// never returns, the level reads as a failure).  The worker prefers
// delivering a response in hand, and the wait loop waits (bounded) for the
// remaining workers before the final drain.
func TestQueryNameservers_CancelDrainsLateWinner(t *testing.T) {
	started := make(chan struct{}, 1)
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			started <- struct{}{}
			<-ctx.Done()
			// The authority answered just as the caller canceled: the
			// response is in hand after cancellation.
			time.Sleep(20 * time.Millisecond)
			return nsReply(msg, dns.RcodeSuccess)
		},
	}}
	r := newTestRecursiveNS(client)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type outcome struct {
		resp *dns.Msg
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		resp, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53"},
			Question{Name: "late.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
			nil, false, "example.com.", &defense.Detector{}, false)
		done <- outcome{resp: resp, err: err}
	}()
	<-started
	cancel()
	select {
	case o := <-done:
		if o.err != nil || o.resp == nil {
			t.Fatalf("late NOERROR winner dropped: resp=%v err=%v", o.resp != nil, o.err)
		}
		if o.resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("resp rcode = %d, want NOERROR", o.resp.Rcode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queryNameserversConcurrent did not return")
	}
}

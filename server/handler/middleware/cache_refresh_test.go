package middleware

import (
	"context"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/pending"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
	"golang.org/x/sync/errgroup"
)

// cannedResolver returns a canned result without blocking — it simulates a
// fast upstream so the serve-expired foreground refresh completes before the
// timer fires and the done path rebuilds the response.
type cannedResolver struct{ qr *resolver.QueryResult }

// blockingResolver is a Resolver stub whose Query blocks until released —
// it simulates a slow upstream so the foreground refresh is still running
// when the serve-expired timer fires.
type blockingResolver struct{ release chan struct{} }

func (c *cannedResolver) Query(context.Context, handler.Question, *edns.ECSOption) *resolver.QueryResult {
	return c.qr
}

func (c *cannedResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (c *cannedResolver) IsTrustedRootKeyTag(uint16) bool { return false }

func (b *blockingResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	<-b.release
	return &resolver.QueryResult{Cacheable: true}
}

func (b *blockingResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (b *blockingResolver) IsTrustedRootKeyTag(uint16) bool { return false }

// TestRefreshCoordinator_StartThrottled_ReleasesGateOnCooldownRefusal locks
// the gate-release discipline: when the cooldown refuses, the in-flight gate
// acquired by tryStart must be released — a leaked gate would block every
// future refresh for the key until the entry evicts.
func TestRefreshCoordinator_StartThrottled_ReleasesGateOnCooldownRefusal(t *testing.T) {
	c := &refreshCoordinator{
		inFlight: pending.NewGroup[handler.PendingKey](),
		cooldown: handler.NewPrefetchCooldown(),
	}
	// Burn the cooldown window: ShouldStart records the timestamp side
	// effect, so a consult within the window is refused.  Use the same
	// clock startThrottled reads (Unix nanoseconds, now).
	now := time.Now().UnixNano()
	c.cooldown.ShouldStart("example.com.", dns.TypeA, now, 10_000_000_000)
	if c.startThrottled("example.com.", dns.TypeA, dns.ClassINET, nil) {
		t.Fatal("cooldown window active — startThrottled must refuse")
	}
	if !c.tryStart("example.com.", dns.TypeA, dns.ClassINET, nil) {
		t.Fatal("gate must be free after a cooldown refusal — it was leaked")
	}
	c.finish("example.com.", dns.TypeA, dns.ClassINET, nil)
}

// TestServeExpiredWithRefresh_BackgroundExitNeverReleasesGate locks the
// acquire/release pairing across the serve-expired timer path: the
// background closure holds no release token, so a refresh-ctx cancellation
// that wakes it while the foreground refresh is still running must NOT
// finish the in-flight gate — pending.Group.Done deletes the key
// unconditionally, so the extra finish would drop the foreground's lock and
// let a second refresh acquire while one is still running.
func TestServeExpiredWithRefresh_BackgroundExitNeverReleasesGate(t *testing.T) {
	rel := make(chan struct{})
	store := testStore(t)
	defer func() { _ = store.Close() }()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(4)
	refreshCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &refreshCoordinator{
		store:    store,
		resolver: &blockingResolver{release: rel},
		inFlight: pending.NewGroup[handler.PendingKey](),
		group:    g,
		ctx:      refreshCtx,
	}

	qname, qtype, qclass := "example.com.", dns.TypeA, uint16(dns.ClassINET)
	if !c.tryStart(qname, qtype, qclass, nil) {
		t.Fatal("gate must be free at start")
	}

	qctx := initQuestion(&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     qname,
		Qtype:     qtype,
		StartTime: time.Now(),
		Protocol:  "udp",
		Res:       handler.BuildResponseMsg(testQuery(t)),
	})
	_ = c.serveExpiredWithRefresh(qctx, qname, qtype, qclass, nil)

	// serveExpiredWithRefresh returned via the timer path — the foreground
	// refresh is still blocked in Query.  Cancel the refresh context so the
	// background closure exits: under the old CAS discipline it released the
	// foreground's gate here (a release for a gate it never acquired).
	cancel()
	time.Sleep(200 * time.Millisecond) // let the background goroutine wind down

	if c.tryStart(qname, qtype, qclass, nil) {
		c.finish(qname, qtype, qclass, nil)
		t.Fatal("background exit released the gate while the foreground refresh is still running")
	}

	// The foreground refresh still owns the gate; releasing it must free the
	// key exactly once.
	close(rel)
	waitDone := make(chan struct{})
	go func() { defer close(waitDone); _ = g.Wait() }()
	defer func() { <-waitDone }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c.tryStart(qname, qtype, qclass, nil) {
			c.finish(qname, qtype, qclass, nil)
			return // gate released exactly once, after the foreground finished
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("foreground release never freed the gate")
}

// serveExpiredFast builds a coordinator whose resolver answers immediately
// (the stale-refresh fast path) and runs serveExpiredWithRefresh on a qctx
// holding a stale response.
func serveExpiredFast(t *testing.T, qr *resolver.QueryResult, outbound *edns.ECSOption) *handler.QueryContext {
	t.Helper()
	store := testStore(t)
	defer func() { _ = store.Close() }()

	g, _ := errgroup.WithContext(context.Background())
	g.SetLimit(4)
	c := &refreshCoordinator{
		store:    store,
		resolver: &cannedResolver{qr: qr},
		group:    g,
		ctx:      context.Background(),
	}

	qname, qtype, qclass := "example.com.", dns.TypeA, uint16(dns.ClassINET)
	qctx := initQuestion(&handler.QueryContext{
		Req:         testQuery(t),
		Qname:       qname,
		Qtype:       qtype,
		StartTime:   time.Now(),
		Protocol:    "udp",
		Res:         handler.BuildResponseMsg(testQuery(t)),
		ECSOutbound: outbound,
	})
	_ = c.serveExpiredWithRefresh(qctx, qname, qtype, qclass, nil)
	if err := g.Wait(); err != nil {
		t.Fatalf("refresh group: %v", err)
	}
	return qctx
}

// TestServeExpiredWithRefresh_FastRefreshPropagatesTC locks the TC
// propagation on the fast-refresh path: a truncated fresh result must serve
// TC=1 (the client retries over TCP) — the pre-shared-pipeline rebuild
// dropped the bit and presented a partial RRset as complete.
func TestServeExpiredWithRefresh_FastRefreshPropagatesTC(t *testing.T) {
	qctx := serveExpiredFast(t, &resolver.QueryResult{
		Answer:    []dns.RR{testARecord("192.0.2.1")}, // partial RRset
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
		Truncated: true,
	}, nil)

	if qctx.Res == nil || !qctx.Res.Truncated {
		t.Fatalf("fast-refreshed response must carry TC, got %+v", qctx.Res)
	}
	if qctx.Result != "miss" {
		t.Fatalf("fast-refresh classification = %q, want miss", qctx.Result)
	}
	if qctx.EDE != nil {
		t.Fatalf("fresh answer must clear the stale-answer EDE, got %+v", qctx.EDE)
	}
}

// TestServeExpiredWithRefresh_FastRefreshVerifiesECS locks the RFC 7871
// §7.3 anti-spoof gate on the fast-refresh path: a fresh result whose ECS
// echo does not match the clamped outbound option must SERVFAIL — the
// pre-shared-pipeline rebuild served it unchecked.
func TestServeExpiredWithRefresh_FastRefreshVerifiesECS(t *testing.T) {
	qctx := serveExpiredFast(t, &resolver.QueryResult{
		Answer:    []dns.RR{testARecord("192.0.2.1")},
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
		// Echo names a different address than the outbound option — a
		// misrouted or spoofed response by §7.3.
		ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: []byte{203, 0, 113, 99}},
	}, &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: []byte{192, 0, 2, 1}})

	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeServerFailure {
		t.Fatalf("ECS echo mismatch must SERVFAIL on the stale-refresh path, got %+v", qctx.Res)
	}
	if qctx.Result != "error" {
		t.Fatalf("ECS-mismatch classification = %q, want error", qctx.Result)
	}
}

// TestServeExpiredWithRefresh_FastRefreshCarriesResolutionMetadata pins the
// journal classification on the stale-refresh fast path: buildFreshResponse
// must publish the QueryResult into qctx.ResolutionResult — the Stats
// middleware reads it for every ResultMiss record, and the refresh path
// never runs the Resolution middleware.  Without the assignment a
// refresh-completed serve journals "miss" with no DNSSEC/Poisoned class.
func TestServeExpiredWithRefresh_FastRefreshCarriesResolutionMetadata(t *testing.T) {
	qctx := serveExpiredFast(t, &resolver.QueryResult{
		Answer:    []dns.RR{testARecord("192.0.2.1")},
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
		Validated: true,
	}, nil)

	if qctx.ResolutionResult == nil {
		t.Fatal("fast-refresh serve left ResolutionResult nil — the stats journal records the miss with no DNSSEC classification")
	}
	if !qctx.ResolutionResult.Validated {
		t.Fatal("ResolutionResult lost the validated flag")
	}
}

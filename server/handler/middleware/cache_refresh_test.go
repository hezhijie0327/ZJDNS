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

// blockingResolver is a Resolver stub whose Query blocks until released —
// it simulates a slow upstream so the foreground refresh is still running
// when the serve-expired timer fires.
type blockingResolver struct{ release chan struct{} }

func (b *blockingResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	<-b.release
	return &resolver.QueryResult{Cacheable: true}
}

func (b *blockingResolver) UpstreamServers() []*config.UpstreamServer { return nil }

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

	qctx := (&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     qname,
		Qtype:     qtype,
		StartTime: time.Now().Unix(),
		Protocol:  "udp",
		Res:       handler.BuildResponseMsg(testQuery(t)),
	}).InitQuestion()
	_ = c.serveExpiredWithRefresh(qctx, qname, qtype, qclass, nil, nil)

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

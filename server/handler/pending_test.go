package handler

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/edns"
	"zjdns/internal/pending"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

func TestPendingRequests_LeaderAndFollower(t *testing.T) {
	pr := NewPendingRequests()

	qname := "example.com."
	qtype := dns.TypeA
	qclass := uint16(dns.ClassINET)

	// Leader.
	tok, _, follower := pr.Join(qname, qtype, qclass, nil, false)
	if follower {
		t.Fatal("expected leader")
	}

	// Follower: start goroutine, wait for it to be blocked in Join(),
	// then call Done().
	followerJoined := make(chan struct{})
	var followerResult *resolver.QueryResult
	var wg sync.WaitGroup
	wg.Go(func() {
		close(followerJoined)
		_, r, f := pr.Join(qname, qtype, qclass, nil, false)
		if !f {
			t.Error("expected follower (follower=true)")
		}
		followerResult = r
	})

	<-followerJoined
	// Allow the follower goroutine to register in Join() before Done() —
	// otherwise it becomes a new leader and the test fails spuriously
	// (mirrors the sleep in TestPendingRequests_MultipleFollowers).
	time.Sleep(time.Millisecond)

	expected := &resolver.QueryResult{Server: "test-server"}
	pr.Done(tok, expected)

	wg.Wait()

	if followerResult == nil {
		t.Fatal("follower should have received a result")
	}
	if followerResult.Server != expected.Server {
		t.Errorf("follower server = %q, want %q", followerResult.Server, expected.Server)
	}
}

func TestPendingRequests_MultipleFollowers(t *testing.T) {
	pr := NewPendingRequests()

	qname := "example.com."
	qtype := dns.TypeAAAA
	qclass := uint16(dns.ClassINET)

	tok, _, follower := pr.Join(qname, qtype, qclass, nil, false)
	if follower {
		t.Fatal("expected leader")
	}

	const numFollowers = 10
	var wg sync.WaitGroup
	var received atomic.Int32
	entered := make(chan struct{}, numFollowers)

	for range numFollowers {
		wg.Go(func() {
			entered <- struct{}{}
			_, _, f := pr.Join(qname, qtype, qclass, nil, false)
			if !f {
				t.Error("expected follower")
			}
			received.Add(1)
		})
	}

	for range numFollowers {
		<-entered
	}
	time.Sleep(time.Millisecond)

	pr.Done(tok, &resolver.QueryResult{Server: "shared"})

	wg.Wait()

	if n := received.Load(); n != int32(numFollowers) {
		t.Errorf("followers completed = %d, want %d", n, numFollowers)
	}
}

func TestPendingRequests_DifferentKeys(t *testing.T) {
	pr := NewPendingRequests()
	qclass := uint16(dns.ClassINET)

	tok, _, f := pr.Join("example.com.", dns.TypeA, qclass, nil, false)
	if f {
		t.Fatal("expected leader for key A")
	}
	tokA, _, f := pr.Join("example.com.", dns.TypeAAAA, qclass, nil, false)
	if f {
		t.Fatal("expected leader for key B (different qtype)")
	}

	ecsOpt := &edns.ECSOption{Address: net.ParseIP("1.1.1.1"), SourcePrefix: 24}
	tokB, _, f := pr.Join("example.com.", dns.TypeA, qclass, ecsOpt, false)
	if f {
		t.Fatal("expected leader for key C (different ECS)")
	}

	tokC, _, f := pr.Join("example.com.", dns.TypeA, qclass, nil, true)
	if f {
		t.Fatal("expected leader for key D (different DNSSEC)")
	}

	pr.Done(tok, &resolver.QueryResult{Server: "A"})
	pr.Done(tokA, &resolver.QueryResult{Server: "B"})
	pr.Done(tokB, &resolver.QueryResult{Server: "C"})
	pr.Done(tokC, &resolver.QueryResult{Server: "D"})
}

func TestPendingRequests_DoneWithoutJoin(t *testing.T) {
	pr := NewPendingRequests()
	pr.Done(pending.Token[PendingKey, *resolver.QueryResult]{}, &resolver.QueryResult{}) // must not panic
}

func TestPendingRequests_ECSVariation(t *testing.T) {
	pr := NewPendingRequests()
	qclass := uint16(dns.ClassINET)

	ecs1 := &edns.ECSOption{Address: net.ParseIP("10.0.0.1"), SourcePrefix: 24}
	ecs2 := &edns.ECSOption{Address: net.ParseIP("10.0.0.2"), SourcePrefix: 24}
	ecs3 := &edns.ECSOption{Address: net.ParseIP("10.0.0.1"), SourcePrefix: 16}

	for _, tc := range []struct {
		name   string
		qname  string
		qtype  uint16
		ecsOpt *edns.ECSOption
	}{
		{"ecs1", "example.com.", dns.TypeA, ecs1},
		{"ecs2-different-ip", "example.com.", dns.TypeA, ecs2},
		{"ecs3-different-prefix", "example.com.", dns.TypeA, ecs3},
	} {
		tok, _, f := pr.Join(tc.qname, tc.qtype, qclass, tc.ecsOpt, false)
		if f {
			t.Errorf("%s: expected leader, got follower", tc.name)
		}
		pr.Done(tok, &resolver.QueryResult{})
	}
}

func TestPendingRequests_ConcurrentSameKey(t *testing.T) {
	pr := NewPendingRequests()
	qname := "concurrent.example.com."
	qclass := uint16(dns.ClassINET)

	const goroutines = 50
	type outcome struct {
		tok      pending.Token[PendingKey, *resolver.QueryResult]
		follower bool
	}
	allSpawned := make(chan struct{})
	joined := make(chan outcome, goroutines)
	for range goroutines {
		go func() {
			<-allSpawned
			tok, _, f := pr.Join(qname, dns.TypeA, qclass, nil, false)
			joined <- outcome{tok: tok, follower: f}
		}()
	}
	close(allSpawned)

	// Every goroutine has JOINED before the leader completes: a Join that
	// arrives after Done starts a second flight by design, so the count is
	// taken from the joins themselves, never from a sleep.
	var leaders, followers int
	var leaderTok pending.Token[PendingKey, *resolver.QueryResult]
	for range goroutines {
		o := <-joined
		if o.follower {
			followers++
			continue
		}
		leaders++
		leaderTok = o.tok
	}
	if leaders != 1 {
		t.Errorf("expected exactly 1 leader, got %d", leaders)
	}

	pr.Done(leaderTok, &resolver.QueryResult{Server: "upstream"})

	if followers != goroutines-1 {
		t.Errorf("expected %d followers, got %d", goroutines-1, followers)
	}
}

func TestPendingRequests_NilECSAndZeroECSAreSameKey(t *testing.T) {
	pr := NewPendingRequests()
	qclass := uint16(dns.ClassINET)

	var nilECS *edns.ECSOption
	zeroECS := &edns.ECSOption{}

	tok, _, f := pr.Join("example.com.", dns.TypeA, qclass, nilECS, false)
	if f {
		t.Fatal("expected leader for nil ECS")
	}

	started := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		close(started)
		_, _, f := pr.Join("example.com.", dns.TypeA, qclass, zeroECS, false)
		if !f {
			t.Error("expected follower for zero-value ECS (same key as nil ECS)")
		}
	})

	<-started
	time.Sleep(time.Millisecond)
	pr.Done(tok, &resolver.QueryResult{Server: "done"})
	wg.Wait()
}

// ── Refresh group tests (pending.Group, skip-follower) ──────────────────────

func TestPendingRefreshes_LeaderAndFollower(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()

	qname := "example.com."
	qtype := dns.TypeA
	qclass := uint16(dns.ClassINET)

	key := BuildPendingKey(qname, qtype, qclass, nil, false)

	if !pr.Start(key) {
		t.Fatal("expected leader for first call")
	}

	if pr.Start(key) {
		t.Fatal("expected follower rejection for duplicate key")
	}

	pr.Done(key)

	if !pr.Start(key) {
		t.Fatal("expected leader after Done")
	}
	pr.Done(key)
}

func TestPendingRefreshes_DifferentKeys(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()

	keyA := BuildPendingKey("example.com.", dns.TypeA, uint16(dns.ClassINET), nil, false)
	keyAAAA := BuildPendingKey("example.com.", dns.TypeAAAA, uint16(dns.ClassINET), nil, false)
	keyOther := BuildPendingKey("other.com.", dns.TypeA, uint16(dns.ClassINET), nil, false)

	if !pr.Start(keyA) {
		t.Fatal("expected leader for type A")
	}
	if !pr.Start(keyAAAA) {
		t.Fatal("expected leader for type AAAA (different qtype)")
	}
	if !pr.Start(keyOther) {
		t.Fatal("expected leader for different qname")
	}

	pr.Done(keyA)
	pr.Done(keyAAAA)
	pr.Done(keyOther)
}

func TestPendingRefreshes_ECSVariation(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	qclass := uint16(dns.ClassINET)

	ecsKey := BuildPendingKey("example.com.", dns.TypeA, qclass, &edns.ECSOption{Address: nil, SourcePrefix: 24}, false)
	nilKey := BuildPendingKey("example.com.", dns.TypeA, qclass, nil, false)

	if !pr.Start(ecsKey) {
		t.Fatal("expected leader for ECS")
	}
	if pr.Start(nilKey) {
		t.Fatal("expected follower for nil ECS (same as empty ECS)")
	}

	pr.Done(ecsKey)
}

func TestPendingRefreshes_ConcurrentSameKey(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	key := BuildPendingKey("concurrent.example.com.", dns.TypeA, uint16(dns.ClassINET), nil, false)

	const goroutines = 50
	var leaders atomic.Int32
	var followers atomic.Int32
	completed := make(chan struct{}, goroutines)
	allSpawned := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			<-allSpawned
			if pr.Start(key) {
				leaders.Add(1)
			} else {
				followers.Add(1)
			}
			completed <- struct{}{}
		}()
	}

	close(allSpawned)

	for range goroutines {
		<-completed
	}

	if n := leaders.Load(); n != 1 {
		t.Errorf("expected exactly 1 leader, got %d", n)
	}

	pr.Done(key)

	wg.Wait()

	if n := followers.Load(); n != int32(goroutines-1) {
		t.Errorf("expected %d followers, got %d", goroutines-1, n)
	}
}

func TestPendingRefreshes_MultipleFollowers(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	key := BuildPendingKey("example.com.", dns.TypeAAAA, uint16(dns.ClassINET), nil, false)

	if !pr.Start(key) {
		t.Fatal("expected leader")
	}

	const numFollowers = 10
	var rejected atomic.Int32
	completed := make(chan struct{}, numFollowers)

	var wg sync.WaitGroup
	for range numFollowers {
		wg.Go(func() {
			if !pr.Start(key) {
				rejected.Add(1)
			}
			completed <- struct{}{}
		})
	}

	for range numFollowers {
		<-completed
	}

	if n := rejected.Load(); n != int32(numFollowers) {
		t.Errorf("followers rejected = %d, want %d", n, numFollowers)
	}

	pr.Done(key)
	wg.Wait()
}

func TestPendingRefreshes_DoneWithoutStart(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	pr.Done(BuildPendingKey("no-such-key.", dns.TypeA, uint16(dns.ClassINET), nil, false))
}

func TestPendingRefreshes_CDKeyIsolation(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	qclass := uint16(dns.ClassINET)

	keyWithCD := BuildPendingKey("example.com.", dns.TypeA, qclass, nil, true)
	keyWithoutCD := BuildPendingKey("example.com.", dns.TypeA, qclass, nil, false)

	if !pr.Start(keyWithCD) {
		t.Fatal("expected leader for cd=true")
	}
	if !pr.Start(keyWithoutCD) {
		t.Fatal("expected leader for cd=false (different key)")
	}

	pr.Done(keyWithCD)
	pr.Done(keyWithoutCD)
}

func TestPendingRefreshes_LeaderDoneFollowerCanProceed(t *testing.T) {
	pr := pending.NewGroup[PendingKey]()
	key := BuildPendingKey("test.example.com.", dns.TypeA, uint16(dns.ClassINET), nil, false)

	if !pr.Start(key) {
		t.Fatal("expected leader")
	}

	followerStarted := make(chan struct{})
	followerDone := make(chan struct{})
	go func() {
		close(followerStarted)
		for pr.Start(key) == false {
			time.Sleep(time.Microsecond)
		}
		pr.Done(key)
		close(followerDone)
	}()

	<-followerStarted

	pr.Done(key)

	select {
	case <-followerDone:
	case <-time.After(time.Second):
		t.Fatal("follower never became leader after Done")
	}
}

// ── R3-M4: LRU-evicted in-flight call ─────────────────────────────────────────
// The eviction-wake semantics are tested in internal/pending (TestCallGroup_
// EvictionWakesFollower).  Here we verify the handler layer maps the sentinel
// error correctly.

func TestPendingRequests_EvictedErrorMapping(t *testing.T) {
	// Verify that PendingRequests.Join maps pending.ErrEvicted → errPendingEvicted.
	// Capacity-1 so the second key evicts the first.
	pr := &PendingRequests{
		cg: pending.NewCallGroup[PendingKey, *resolver.QueryResult](
			1,
			10*time.Second,
			nil,
		),
	}

	// Leader for key A.
	_, _, follower := pr.Join("a.example.com.", dns.TypeA, dns.ClassINET, nil, false)
	if follower {
		t.Fatal("first join must be the leader")
	}

	// Follower for key A.
	got := make(chan *resolver.QueryResult, 1)
	go func() {
		_, qr, f := pr.Join("a.example.com.", dns.TypeA, dns.ClassINET, nil, false)
		if f {
			got <- qr
		} else {
			got <- nil
		}
	}()
	time.Sleep(100 * time.Millisecond)

	// Evict key A by joining key B.
	tokB, _, follower := pr.Join("b.example.com.", dns.TypeA, dns.ClassINET, nil, false)
	if follower {
		t.Fatal("second join must be the leader")
	}

	select {
	case qr := <-got:
		if qr == nil {
			t.Fatal("follower became leader instead of observing eviction")
		}
		if !errors.Is(qr.Err, errPendingEvicted) {
			t.Errorf("expected errPendingEvicted, got %v", qr.Err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower never woke")
	}
	// Cleanup.
	pr.Done(tokB, &resolver.QueryResult{})
}

// TestDoJoin_LeaderPanicReleasesKey: a panicking leader must publish an
// error and free the pending key — the next query for the same key must run
// as a fresh leader instead of joining a dead entry and eating the 60s
// follower timeout (2026-09 H1).
func TestDoJoin_LeaderPanicReleasesKey(t *testing.T) {
	p := NewPendingRequests()

	calls := 0
	run := func() *resolver.QueryResult {
		calls++
		if calls == 1 {
			panic("boom")
		}
		return &resolver.QueryResult{Rcode: dns.RcodeSuccess}
	}

	// Leader panics; the containment publishes the error and re-raises.
	func() {
		defer func() {
			_ = recover() // expected — the bridge's HandlePanic would log it
		}()
		p.DoJoin("panic.example.com.", dns.TypeA, dns.ClassINET, nil, false, run)
	}()

	// The same key must be immediately re-leadable with a real result.
	qr := p.DoJoin("panic.example.com.", dns.TypeA, dns.ClassINET, nil, false, run)
	if qr == nil || qr.Err != nil {
		t.Fatalf("post-panic query did not lead cleanly: %+v", qr)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2 (panic + real)", calls)
	}
}

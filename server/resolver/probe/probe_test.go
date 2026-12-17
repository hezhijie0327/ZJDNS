package probe

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pending"

	"codeberg.org/miekg/dns"
)

// stubCacheSetter is a no-op CacheSetter with controllable LatencyLastProbe.
type stubCacheSetter struct {
	lastProbe int64
	ok        bool
}

// mapCacheSetter is a per-IP LatencyLastProbe stub.
type mapCacheSetter struct{ last map[string]int64 }

// recordingCacheSetter counts the latency writes a probe round produces.
type recordingCacheSetter struct {
	stubCacheSetter
	batches atomic.Int32
}

// multiPublicAnswer builds n AAAA records with distinct addresses in the
// discard-only block (RFC 6666 100::/64): public to probeableIP and never
// routed to a host, so the tests that run a real probe round stay off the
// network.
func multiPublicAnswer(n int) []dns.RR {
	out := make([]dns.RR, 0, n)
	for i := range n {
		out = append(out, &dns.AAAA{
			Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr(fmt.Sprintf("100::%d", i+1)),
		})
	}
	return out
}

// addrAnswer builds one A or AAAA record per address literal.
func addrAnswer(qname string, addrs ...string) []dns.RR {
	out := make([]dns.RR, 0, len(addrs))
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		if a.Is4() {
			out = append(out, &dns.A{Hdr: dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300}, Addr: a})
			continue
		}
		out = append(out, &dns.AAAA{Hdr: dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300}, Addr: a})
	}
	return out
}

func TestPendingProbes_LeaderAndFollower(t *testing.T) {
	pp := pending.NewGroup[probeKey]()

	qname := "example.com."
	qtype := dns.TypeA

	key := probeKey{qname, qtype}

	if !pp.Start(key) {
		t.Fatal("expected leader for first call")
	}
	if pp.Start(key) {
		t.Fatal("expected follower rejection for duplicate key")
	}

	pp.Done(key)

	if !pp.Start(key) {
		t.Fatal("expected leader after Done")
	}
	pp.Done(key)
}

func TestPendingProbes_DifferentKeys(t *testing.T) {
	pp := pending.NewGroup[probeKey]()

	keyA := probeKey{"example.com.", dns.TypeA}
	keyAAAA := probeKey{"example.com.", dns.TypeAAAA}
	keyOther := probeKey{"other.com.", dns.TypeA}

	if !pp.Start(keyA) {
		t.Fatal("expected leader for type A")
	}
	if !pp.Start(keyAAAA) {
		t.Fatal("expected leader for type AAAA (different qtype)")
	}
	if !pp.Start(keyOther) {
		t.Fatal("expected leader for different qname")
	}

	pp.Done(keyA)
	pp.Done(keyAAAA)
	pp.Done(keyOther)
}

func TestPendingProbes_ConcurrentSameKey(t *testing.T) {
	pp := pending.NewGroup[probeKey]()
	key := probeKey{"concurrent.example.com.", dns.TypeA}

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
			if pp.Start(key) {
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

	pp.Done(key)

	wg.Wait()

	if n := followers.Load(); n != int32(goroutines-1) {
		t.Errorf("expected %d followers, got %d", goroutines-1, n)
	}
}

func TestPendingProbes_MultipleFollowers(t *testing.T) {
	pp := pending.NewGroup[probeKey]()
	key := probeKey{"example.com.", dns.TypeAAAA}

	if !pp.Start(key) {
		t.Fatal("expected leader")
	}

	const numFollowers = 10
	var rejected atomic.Int32
	completed := make(chan struct{}, numFollowers)

	var wg sync.WaitGroup
	for range numFollowers {
		wg.Go(func() {
			if !pp.Start(key) {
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

	pp.Done(key)
	wg.Wait()
}

func TestPendingProbes_DoneWithoutStart(t *testing.T) {
	pp := pending.NewGroup[probeKey]()
	pp.Done(probeKey{"no-such-key.", dns.TypeA})
}

func TestPendingProbes_LeaderDoneFollowerCanProceed(t *testing.T) {
	pp := pending.NewGroup[probeKey]()
	key := probeKey{"test.example.com.", dns.TypeA}

	if !pp.Start(key) {
		t.Fatal("expected leader")
	}

	followerStarted := make(chan struct{})
	followerDone := make(chan struct{})
	go func() {
		close(followerStarted)
		for pp.Start(key) == false {
			time.Sleep(time.Microsecond)
		}
		pp.Done(key)
		close(followerDone)
	}()

	<-followerStarted

	pp.Done(key)

	select {
	case <-followerDone:
	case <-time.After(time.Second):
		t.Fatal("follower never became leader after Done")
	}
}

// --- NS probe dedup tests ---

func TestTryStartNSProbe_LeaderAndFollower(t *testing.T) {
	key := "10.0.0.1,10.0.0.2"

	if !nsPending.Start(key) {
		t.Fatal("expected leader")
	}
	if nsPending.Start(key) {
		t.Fatal("expected follower rejection")
	}

	nsPending.Done(key)

	if !nsPending.Start(key) {
		t.Fatal("expected leader after finish")
	}
	nsPending.Done(key)
}

func TestTryStartNSProbe_DifferentKeys(t *testing.T) {
	if !nsPending.Start("1.1.1.1,2.2.2.2") {
		t.Fatal("expected leader for key A")
	}
	if !nsPending.Start("3.3.3.3,4.4.4.4") {
		t.Fatal("expected leader for key B")
	}

	nsPending.Done("1.1.1.1,2.2.2.2")
	nsPending.Done("3.3.3.3,4.4.4.4")
}

func TestBuildNSProbeKey_SortsDeterministically(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("10.0.0.3"),
		net.ParseIP("10.0.0.1"),
		net.ParseIP("10.0.0.2"),
	}
	key1 := buildNSProbeKey(ips)
	key2 := buildNSProbeKey(ips)

	if key1 != key2 {
		t.Errorf("expected identical keys, got %q and %q", key1, key2)
	}
	if key1 != "10.0.0.1,10.0.0.2,10.0.0.3" {
		t.Errorf("expected sorted key, got %q", key1)
	}
}

func TestTryStartNSProbe_DoneWithoutStart(t *testing.T) {
	nsPending.Done("no-such-key")
}

func TestTryStartNSProbe_ConcurrentSameKey(t *testing.T) {
	key := "192.168.0.1,192.168.0.2"
	const goroutines = 20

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
			if nsPending.Start(key) {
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

	nsPending.Done(key)
	wg.Wait()

	if n := followers.Load(); n != int32(goroutines-1) {
		t.Errorf("expected %d followers, got %d", goroutines-1, n)
	}
}

func (s *stubCacheSetter) Set(string, uint16, uint16, *edns.ECSOption, []dns.RR, []dns.RR, []dns.RR, bool, uint16) {
}

func (s *stubCacheSetter) UpdateLatency(string, int)         {}
func (s *stubCacheSetter) UpdateLatencyBatch(map[string]int) {}

func (s *stubCacheSetter) LatencyLastProbe(string) (int64, bool) {
	return s.lastProbe, s.ok
}

// TestStart_RoundCapBoundedSpawn pins the round-cap admission gate: a flood
// of distinct multi-address qnames must not queue unbounded probe rounds — bgGroup
// invocations are capped at DefaultLatencyProbeMaxRounds while rounds are
// in flight (the goroutine/memory amplification vector).
func TestStart_RoundCapBoundedSpawn(t *testing.T) {
	started := make(chan struct{}, 64)
	block := make(chan struct{})
	var invocations atomic.Int32
	p := New(&stubCacheSetter{}, func(fn func() error) {
		// Asynchronous like the production errgroup.Go — a synchronous
		// body would deadlock the caller inside Start.
		invocations.Add(1)
		go func() {
			started <- struct{}{}
			<-block  // hold the round in flight
			_ = fn() // _ = error: stub round, result intentionally discarded
		}()
	}, t.Context(), []config.LatencyProbeStep{{Protocol: config.ProtoDNS, Port: 53, Timeout: 10}})

	const flood = 50
	for i := range flood {
		p.Start(fmt.Sprintf("flood%d.example.com.", i), dns.TypeAAAA, multiPublicAnswer(4), nil, nil, false, nil)
	}

	for range config.DefaultLatencyProbeMaxRounds {
		<-started
	}
	select {
	case <-started:
		t.Fatalf("bgGroup spawned %d rounds, want ≤ %d — queued rounds grow without bound under a distinct-qname flood",
			invocations.Load(), config.DefaultLatencyProbeMaxRounds)
	default:
	}
	close(block)
}

// TestStart_PendingReleasedOnCapDrop pins that a round-cap-dropped probe
// releases its pending key — the same qname must be probeable again later.
func TestStart_PendingReleasedOnCapDrop(t *testing.T) {
	started := make(chan struct{}, 64)
	block := make(chan struct{})
	p := New(&stubCacheSetter{}, func(fn func() error) {
		go func() {
			started <- struct{}{}
			<-block
			_ = fn() // _ = error: stub round, result intentionally discarded
		}()
	}, t.Context(), []config.LatencyProbeStep{{Protocol: config.ProtoDNS, Port: 53, Timeout: 10}})

	p.Start("cap.example.com.", dns.TypeAAAA, multiPublicAnswer(4), nil, nil, false, nil)
	<-started

	// Cap is full — this call must be dropped AND release the pending key.
	for i := range 10 {
		p.Start(fmt.Sprintf("drop%d.example.com.", i), dns.TypeAAAA, multiPublicAnswer(4), nil, nil, false, nil)
	}
	close(block)
	// All rounds exit; after drain the same qname must be startable again.
	deadline := time.After(2 * time.Second)
	for {
		if p.pending.Start(probeKey{qname: "cap.example.com.", qtype: dns.TypeAAAA}) {
			p.pending.Done(probeKey{qname: "cap.example.com.", qtype: dns.TypeAAAA})
			break // not stuck — pending was released on the cap drop
		}
		select {
		case <-deadline:
			t.Fatal("pending key still held after cap drop — later probes for this qname are locked out forever")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (m *mapCacheSetter) Set(string, uint16, uint16, *edns.ECSOption, []dns.RR, []dns.RR, []dns.RR, bool, uint16) {
}
func (m *mapCacheSetter) UpdateLatency(string, int)         {}
func (m *mapCacheSetter) UpdateLatencyBatch(map[string]int) {}
func (m *mapCacheSetter) LatencyLastProbe(ip string) (int64, bool) {
	v, ok := m.last[ip]
	return v, ok
}

func (r *recordingCacheSetter) UpdateLatencyBatch(map[string]int) { r.batches.Add(1) }

func TestTryProbeNSAddrs_SingleNewIP(t *testing.T) {
	now := log.NowUnix()
	cache := &mapCacheSetter{last: map[string]int64{"100::1": now}}

	if !TryProbeNSAddrs(cache, []string{"[100::1]:53", "[100::2]:53"}) {
		t.Fatal("a single unprobed address among probed siblings must be worth probing")
	}
}

func TestTryProbeNSAddrs_AllRecent(t *testing.T) {
	now := log.NowUnix()
	cache := &mapCacheSetter{last: map[string]int64{"100::1": now, "100::2": now}}

	if TryProbeNSAddrs(cache, []string{"[100::1]:53", "[100::2]:53"}) {
		t.Fatal("all addresses recently probed — no probe expected")
	}
}

func TestTryProbeNSAddrs_PrivateOnly(t *testing.T) {
	cache := &mapCacheSetter{last: map[string]int64{}}

	if TryProbeNSAddrs(cache, []string{"10.0.0.1:53", "192.168.1.1:53"}) {
		t.Fatal("private-only set must not probe")
	}
}

// TestProbeableIP pins the probe eligibility rule: public unicast only.
func TestProbeableIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"2606:4700::1111", true},
		{"100::1", true}, // discard-only: not special-use, simply never answered
		{"127.0.0.1", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"fd00::1", false},
		{"169.254.1.1", false},
		{"fe80::1", false},
		{"100.64.0.1", false}, // shared address space (RFC 6598)
		{"0.0.0.0", false},
		{"224.0.0.1", false},
		{"192.0.2.1", false}, // documentation
		{"203.0.113.1", false},
		{"2001:db8::1", false},
		{"240.0.0.1", false}, // reserved
	}
	for _, c := range cases {
		if got := probeableIP(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("probeableIP(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
	if probeableIP(nil) {
		t.Error("probeableIP(nil) = true, want false")
	}
}

// TestProbeableRecords pins the answer filter: only the public A/AAAA
// records survive, in answer order, and nothing else does.
func TestProbeableRecords(t *testing.T) {
	answer := addrAnswer("name.example.com.", "10.0.0.1", "100::1", "192.168.1.1", "127.0.0.1", "100::2", "203.0.113.1")
	answer = append(answer, &dns.CNAME{Hdr: dns.Header{Name: "name.example.com.", Class: dns.ClassINET, TTL: 300}, Target: "target.example.com."})

	got := probeableRecords(answer)
	if len(got) != 2 {
		t.Fatalf("probeable records = %d, want 2 (the two public addresses)", len(got))
	}
	for i, want := range []string{"100::1", "100::2"} {
		if ip, ok := zdnsutil.ExtractIPString(got[i]); !ok || ip != want {
			t.Errorf("probeable record %d = %v, want %s", i, got[i], want)
		}
	}
}

// TestStart_ProbesPublicAddressesOnly pins the answer-path gate: an answer
// starts a probe round only when two of its addresses can be ranked.  A LAN,
// loopback, link-local, CGN or documentation name starts none — its records
// were never worth a measurement, and the probe steps must not be aimed at
// them — and one public address beside them is not enough to rank.
func TestStart_ProbesPublicAddressesOnly(t *testing.T) {
	cases := []struct {
		desc  string
		addrs []string
		probe bool
	}{
		{"public pair", []string{"100::1", "100::2"}, true},
		{"public pair beside private", []string{"100::1", "10.0.0.1", "100::2", "192.168.1.1"}, true},
		{"LAN only", []string{"10.0.0.1", "10.0.0.2", "192.168.1.1"}, false},
		{"ULA only", []string{"fd00::1", "fd00::2"}, false},
		{"loopback pair", []string{"127.0.0.1", "127.0.0.2"}, false},
		{"link-local pair", []string{"169.254.1.1", "fe80::1"}, false},
		{"CGN pair", []string{"100.64.0.1", "100.64.0.2"}, false},
		{"documentation pair", []string{"203.0.113.1", "2001:db8::1"}, false},
		{"one public beside private", []string{"100::1", "10.0.0.1"}, false},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			p := New(&stubCacheSetter{}, func(fn func() error) {
				go func() {
					started <- struct{}{}
					<-release
					_ = fn() // _ = error: stub round, result intentionally discarded
				}()
			}, t.Context(), []config.LatencyProbeStep{{Protocol: config.ProtoDNS, Port: 53, Timeout: 10}})

			p.Start("name.example.com.", dns.TypeAAAA, addrAnswer("name.example.com.", c.addrs...), nil, nil, false, nil)
			got := false
			select {
			case <-started:
				got = true
			case <-time.After(50 * time.Millisecond):
			}
			close(release)
			if got != c.probe {
				t.Fatalf("probe round started = %v, want %v", got, c.probe)
			}
		})
	}
}

// TestTryProbeNSAddrs_SkipsSpecialUse pins the NS-side rule: what the public
// Internet cannot route is never probed, whatever else is in the set.
func TestTryProbeNSAddrs_SkipsSpecialUse(t *testing.T) {
	cache := &mapCacheSetter{last: map[string]int64{}}
	for _, addrs := range [][]string{
		{"100.64.0.1:53", "100.64.0.2:53"},          // shared address space
		{"169.254.1.1:53", "[fe80::1]:53"},          // link-local
		{"203.0.113.1:53", "[2001:db8::1]:53"},      // documentation
		{"127.0.0.1:53", "10.0.0.1:53", "[::1]:53"}, // loopback and private
	} {
		if TryProbeNSAddrs(cache, addrs) {
			t.Errorf("TryProbeNSAddrs(%v) = true, want false — non-public NS addresses must not probe", addrs)
		}
	}
}

// TestProbeNSAddrs_SkipsNonPublic pins that a non-public NS set records no
// latency at all: the addresses are dropped before any probe is attempted.
func TestProbeNSAddrs_SkipsNonPublic(t *testing.T) {
	cache := &recordingCacheSetter{}

	ProbeNSAddrs(t.Context(), cache, []string{"10.0.0.1:53", "192.168.1.1:53", "100.64.0.1:53", "[fd00::1]:53"})

	if n := cache.batches.Load(); n != 0 {
		t.Fatalf("latency batch writes = %d, want 0 for an all-non-public NS set", n)
	}
}

func TestSharedNSProber_Singleton(t *testing.T) {
	first := sharedNSProber()
	if first != sharedNSProber() {
		t.Fatal("sharedNSProber must return one engine")
	}
}

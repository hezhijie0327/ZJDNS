package cache

import (
	"net/netip"
	"testing"
	"zjdns/config"
	msgpool "zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// benchGet prepares one cached A answer with k distinct answer IPs and
// optional latency data, then measures Get (buildEntry incl. latency sort).
func benchGet(b *testing.B, withLatency bool, answers int) {
	c := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	var ans []dns.RR
	for i := range answers {
		addr := netip.MustParseAddr("1.2.3." + itoaBench(i))
		ans = append(ans, &dns.A{Hdr: dns.Header{Name: "bench.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: addr})
	}
	c.Set("bench.example.com.", dns.TypeA, dns.ClassINET, nil, ans, nil, nil, false, 0)
	if withLatency {
		for i := range answers {
			c.UpdateLatency("1.2.3."+itoaBench(i), 10+i)
		}
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			e, ok, _ := c.Get("bench.example.com.", dns.TypeA, dns.ClassINET, nil)
			if !ok {
				b.Fatal("miss")
			}
			// Mirror the serve path: Message.Put recycles the wire after the
			// response is written; the offsets are released by the serve path
			// and the entry shell returns to its pool in buildCacheResponse.
			msgpool.ReleaseWire(e.ResponseWire)
			ReleaseTTLOffsets(e.TTLOffsets)
			ReleaseEntry(e)
		}
	})
}

func itoaBench(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func BenchmarkCacheGet_LatencySort8(b *testing.B)  { benchGet(b, true, 8) }
func BenchmarkCacheGet_NoLatency8(b *testing.B)    { benchGet(b, false, 8) }
func BenchmarkCacheGet_LatencySort1(b *testing.B)  { benchGet(b, true, 1) }
func BenchmarkCacheGet_NoLatency1(b *testing.B)    { benchGet(b, false, 1) }
func BenchmarkCacheGet_LatencySort16(b *testing.B) { benchGet(b, true, 16) }

// TestLatencyFastPathZeroShellAlloc pins the sorted-wire fast path's
// zero-allocation contract: the fast return must not abandon the generic
// path's entry shell — a leaked shell drains entryPool and forces a New
// (one allocation) on every hot-path hit.
func TestLatencyFastPathZeroShellAlloc(t *testing.T) {
	if raceDetectorActive {
		t.Skip("allocation probe: the race detector's shadow allocations inflate AllocsPerRun")
	}
	c := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	ans := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "z.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.10")},
		&dns.A{Hdr: dns.Header{Name: "z.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.20")},
	}
	c.Set("z.example.com.", dns.TypeA, dns.ClassINET, nil, ans, nil, nil, false, 0)
	c.UpdateLatency("1.2.3.10", 100)
	c.UpdateLatency("1.2.3.20", 5)

	get := func() {
		e, ok, _ := c.Get("z.example.com.", dns.TypeA, dns.ClassINET, nil)
		if !ok {
			t.Fatal("miss")
		}
		msgpool.ReleaseWire(e.ResponseWire)
		ReleaseTTLOffsets(e.TTLOffsets)
		ReleaseEntry(e)
	}
	get() // first hit materializes the per-entry sorted wire
	get() // second hit serves the fast path

	// Single goroutine, every pool stocked: the fast path must recycle
	// everything — wire, offsets and the entry shell.
	if n := testing.AllocsPerRun(50, get); n != 0 {
		t.Fatalf("sorted fast path allocates %v/op — an entry shell is abandoned on the fast return", n)
	}
}

// TestLatencySortedWireCache verifies the per-entry sorted-wire cache:
// repeated hits under the same latency generation skip the re-sort, and a
// latency update (generation bump) reorders the served answers.
func TestLatencySortedWireCache(t *testing.T) {
	c := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	mk := func() []dns.RR {
		return []dns.RR{
			&dns.A{Hdr: dns.Header{Name: "s.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.10")},
			&dns.A{Hdr: dns.Header{Name: "s.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.20")},
		}
	}
	c.Set("s.example.com.", dns.TypeA, dns.ClassINET, nil, mk(), nil, nil, false, 0)
	// 1.2.3.20 fast, 1.2.3.10 slow → 20 first.
	c.UpdateLatency("1.2.3.10", 200)
	c.UpdateLatency("1.2.3.20", 5)

	order := func() []string {
		e, ok, _ := c.Get("s.example.com.", dns.TypeA, dns.ClassINET, nil)
		if !ok {
			t.Fatal("miss")
		}
		defer ReleaseTTLOffsets(e.TTLOffsets)
		msg := new(dns.Msg)
		msg.Data = e.ResponseWire
		if err := msg.Unpack(); err != nil {
			t.Fatalf("unpack sorted wire: %v", err)
		}
		var ips []string
		for _, rr := range msg.Answer {
			ips = append(ips, rr.(*dns.A).Addr.String())
		}
		return ips
	}

	first := order()
	if len(first) != 2 || first[0] != "1.2.3.20" {
		t.Fatalf("first hit order = %v, want 1.2.3.20 first", first)
	}
	// Second hit must serve the cached sorted wire — same order.
	if again := order(); again[0] != "1.2.3.20" {
		t.Fatalf("cached hit order = %v, want 1.2.3.20 first", again)
	}
	// Latency update flips the order on the next hit (generation bump).
	c.UpdateLatency("1.2.3.10", 1)
	c.UpdateLatency("1.2.3.20", 500)
	if flipped := order(); flipped[0] != "1.2.3.10" {
		t.Fatalf("post-update order = %v, want 1.2.3.10 first", flipped)
	}
}

// TestLatencyBatchStableNoBump verifies the batch generation semantics: a
// probe round whose EWMA-smoothed values are unchanged keeps per-entry
// sorted-wire caches valid; a changed value invalidates exactly once.
func TestLatencyBatchStableNoBump(t *testing.T) {
	c := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	ans := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "b.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.10")},
		&dns.A{Hdr: dns.Header{Name: "b.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("1.2.3.20")},
	}
	c.Set("b.example.com.", dns.TypeA, dns.ClassINET, nil, ans, nil, nil, false, 0)
	c.UpdateLatency("1.2.3.10", 100)
	c.UpdateLatency("1.2.3.20", 100)

	sortHit := func() uint64 { return c.latencyGen.Load() }
	_ = sortHit
	gen0 := c.latencyGen.Load()
	// Prime the sorted-wire cache with one hit.
	if _, ok, _ := c.Get("b.example.com.", dns.TypeA, dns.ClassINET, nil); !ok {
		t.Fatal("miss")
	}

	// Same-value probe round (stable RTT, converged EWMA): 100 == 100 →
	// no change → generation must not move.
	c.UpdateLatencyBatch(map[string]int{"1.2.3.10": 100, "1.2.3.20": 100})
	if g := c.latencyGen.Load(); g != gen0 {
		t.Fatalf("stable probe round bumped generation %d → %d", gen0, g)
	}

	// Changed value: exactly one bump.
	c.UpdateLatencyBatch(map[string]int{"1.2.3.10": 5, "1.2.3.20": 100})
	if g := c.latencyGen.Load(); g != gen0+1 {
		t.Fatalf("changed round bumped %d, want exactly +1 (got %d)", g-gen0, g)
	}
}

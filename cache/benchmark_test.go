package cache

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	msgpool "zjdns/internal/pool"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
)

func BenchmarkStoreSetGet(b *testing.B) {
	log.Default.SetLevel(log.Error)
	c := newTestCache()
	defer func() { _ = c.Close() }()

	a := &dns.A{
		Hdr:  dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}

	// The answer slice is built once — production callers pass slices they
	// already own; building one per iteration measured the benchmark, not
	// the cache.
	ans := []dns.RR{a}
	b.ResetTimer()
	for b.Loop() {
		c.Set("www.example.com.", dns.TypeA, dns.ClassINET, nil, ans, nil, nil, false, 0)
		// Mirror the serve path's release contract — Message.Put recycles
		// the wire after the response is written; the offsets go back on
		// the serve path.  Without this the benchmark leaks a pooled wire
		// per iteration and measures GC pressure, not the cache.
		if e, ok, _ := c.Get("www.example.com.", dns.TypeA, dns.ClassINET, nil); ok {
			msgpool.ReleaseWire(e.ResponseWire)
			e.ReleaseOffsets()
			ReleaseEntry(e)
		}
	}
}

func BenchmarkStoreParallel(b *testing.B) {
	log.Default.SetLevel(log.Error)
	c := newTestCache()
	defer func() { _ = c.Close() }()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			name := fmt.Sprintf("host%d.example.com.", i%1000)
			a := &dns.A{
				Hdr:  dns.Header{Name: fmt.Sprintf("host%d.example.com.", i), Class: dns.ClassINET, TTL: 300},
				Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 256)}),
			}
			c.Set(name, dns.TypeA, dns.ClassINET, nil, []dns.RR{a}, nil, nil, false, 0)
			// Release contract as the serve path runs it (see above).
			if e, ok, _ := c.Get(name, dns.TypeA, dns.ClassINET, nil); ok {
				msgpool.ReleaseWire(e.ResponseWire)
				e.ReleaseOffsets()
				ReleaseEntry(e)
			}
			i++
		}
	})
}

// spillBenchCache builds a two-tier cache over a unified-state namespace.
func spillBenchCache(b *testing.B, mem int) *Cache {
	b.Helper()
	entriesNS := benchNamespace(b)
	c := New(
		config.LimitSettings{Mem: mem, Disk: 0},
		config.LimitSettings{Mem: 0, Disk: 0},
		entriesNS, nil,
	)
	return c
}

// benchNamespace opens a unified state store in a temp dir and returns its
// cache namespace (closed via b.Cleanup).
func benchNamespace(b *testing.B) *statestore.Namespace {
	b.Helper()
	store, err := statestore.Open(filepath.Join(b.TempDir(), "bench.state"))
	if err != nil {
		b.Fatal(err)
	}
	ns, err := store.Namespace(statestore.NamespaceCache)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		_ = store.Close(ctx)
	})
	return ns
}

// BenchmarkStoreGetSpillHit measures the memory-miss path with the disk
// tier: spill index lookup + file read + promote back into memory.  Each
// iteration first deletes the target from memory (its OnEvict re-spills the
// unchanged record), so every Get is a genuine disk hit.
func BenchmarkStoreGetSpillHit(b *testing.B) {
	log.Default.SetLevel(log.Error)
	const mem = 1000
	c := spillBenchCache(b, mem)

	// Pre-fill past the mem cap: the sharded LRU rounds capacity up per
	// shard (mem/shards+1 each), so insert mem + a shard-slack margin to
	// guarantee real evictions — the earliest hosts land on disk, the rest
	// stay in memory.
	a := &dns.A{
		Hdr:  dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
	for i := range mem + 16 {
		name := fmt.Sprintf("host%d.example.com.", i)
		c.Set(name, dns.TypeA, dns.ClassINET, nil, []dns.RR{a}, nil, nil, false, 0)
	}
	// Evictions enqueue through the async spill writer — Flush drains the
	// writers before asserting the disk-tier premise.
	c.Flush()
	if got := len(c.spill.Entries()); got == 0 {
		b.Fatalf("setup: nothing spilled (mem=%d)", c.entryCount())
	}

	name := "host0.example.com."
	key := cacheKey{qname: name, qtype: dns.TypeA, qclass: dns.ClassINET}
	b.ResetTimer()
	for b.Loop() {
		c.entries.Delete(key) // memory miss → disk tier
		// The promoted entry owns pooled memory (wire + TTL offsets + shell)
		// — the production caller releases the triple; a benchmark that
		// drops the result measures the pools' New churn, not the cache.
		if e, ok, _ := c.Get(name, dns.TypeA, dns.ClassINET, nil); ok {
			msgpool.ReleaseWire(e.ResponseWire)
			e.ReleaseOffsets()
			ReleaseEntry(e)
		}
	}
}

// BenchmarkStoreSetWithSpill measures the Set hot path when the mem cap is
// reached: every Set evicts the LRU tail, which spills to disk.  Compare
// against BenchmarkStoreSetGet (single-tier) for the eviction-write cost.
func BenchmarkStoreSetWithSpill(b *testing.B) {
	log.Default.SetLevel(log.Error)
	c := spillBenchCache(b, 1000)

	for i := range 1000 {
		name := fmt.Sprintf("host%d.example.com.", i)
		a := &dns.A{
			Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
			Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 256)}),
		}
		c.Set(name, dns.TypeA, dns.ClassINET, nil, []dns.RR{a}, nil, nil, false, 0)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		name := fmt.Sprintf("new%d.example.com.", i%1000)
		a := &dns.A{
			Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
			Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(i % 256)}),
		}
		c.Set(name, dns.TypeA, dns.ClassINET, nil, []dns.RR{a}, nil, nil, false, 0)
	}
}

// BenchmarkSynthesizeNegative_NSECHit measures the RFC 8198 aggressive lookup
// on the miss path: zone pick (map iteration) + canonical binary search +
// Appendix B + wildcard-denial scan over a populated table.
func BenchmarkSynthesizeNegative_NSECHit(b *testing.B) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	soa := &dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600}, Minttl: 900}
	wild := &dns.NSEC{
		Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "albatross.example.com.", TypeBitMap: []uint16{dns.TypeSOA, dns.TypeNS},
	}
	cover := &dns.NSEC{
		Hdr:        dns.Header{Name: "albatross.example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "elephant.example.com.", TypeBitMap: []uint16{dns.TypeA},
	}
	s.IndexNegative("cat.example.com.", dns.ClassINET, []dns.RR{wild, cover},
		[]dns.RR{soa, wild, cover, nsecTestRRSIG(wild.Hdr.Name, dns.TypeNSEC, 0), nsecTestRRSIG(cover.Hdr.Name, dns.TypeNSEC, 0)})

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, ok := s.SynthesizeNegative("dog.example.com.", dns.TypeA, dns.ClassINET); !ok {
			b.Fatal("synthesis missed")
		}
	}
}

// BenchmarkNegativeAncestor measures the RFC 8020 probe: the ancestor walk is
// on EVERY cache miss, so it must stay allocation-free.
func BenchmarkNegativeAncestor_Miss(b *testing.B) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, ok := s.NegativeAncestor("deep.sub.example.com."); ok {
			b.Fatal("unexpected cut")
		}
	}
}

func BenchmarkNegativeAncestor_Hit(b *testing.B) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	soa := &dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600}, Minttl: 900}
	s.Set("foo.example.com.", dns.TypeA, dns.ClassINET, nil, nil, []dns.RR{soa}, nil, false, dns.RcodeNameError)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, ok := s.NegativeAncestor("x.foo.example.com."); !ok {
			b.Fatal("cut missed")
		}
	}
}

// BenchmarkNSECZonePick512 measures the worst-case zone pick: 512 zone
// tables iterated per miss-path synthesis attempt.
func BenchmarkNSECZonePick512(b *testing.B) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	soa := &dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600}, Minttl: 900}
	wild := &dns.NSEC{
		Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "albatross.example.com.", TypeBitMap: []uint16{dns.TypeSOA, dns.TypeNS},
	}
	cover := &dns.NSEC{
		Hdr:        dns.Header{Name: "albatross.example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "elephant.example.com.", TypeBitMap: []uint16{dns.TypeA},
	}
	s.IndexNegative("cat.example.com.", dns.ClassINET, []dns.RR{wild, cover},
		[]dns.RR{soa, wild, cover, nsecTestRRSIG(wild.Hdr.Name, dns.TypeNSEC, 0), nsecTestRRSIG(cover.Hdr.Name, dns.TypeNSEC, 0)})
	for i := range 511 {
		s.insertRanges(nsecZoneKey{apex: zdnsutil.Canonical("z" + strconv.Itoa(i) + ".example."), class: dns.ClassINET},
			[]*nsecRange{{owner: "a." + zdnsutil.Canonical("z"+strconv.Itoa(i)+".example."), next: "z." + zdnsutil.Canonical("z"+strconv.Itoa(i)+".example."), ts: log.NowUnix(), ttl: 3600}},
			nil, nsec3Params{}, log.NowUnix())
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, _, ok := s.SynthesizeNegative("dog.example.com.", dns.TypeA, dns.ClassINET); !ok {
			b.Fatal("synthesis missed")
		}
	}
}

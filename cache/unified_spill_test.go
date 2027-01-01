// Unified-state mode: the cache tiers over statestore namespace views
// (features.state_file) — warm/promote round trips, the stale-window
// miss behavior and the per-namespace FlushDB clear.
package cache

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func aRR(name string, ttl uint32) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: ttl},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
}

// unifiedCache opens a unified store in a temp dir and hands back its
// entries + latency namespace views.
func unifiedCacheStore(t *testing.T) (store *statestore.Store, entriesNS, latNS *statestore.Namespace) {
	t.Helper()
	store, err := statestore.Open(filepath.Join(t.TempDir(), "zjdns.state"))
	if err != nil {
		t.Fatal(err)
	}
	entriesNS, err = store.Namespace(statestore.NamespaceCache)
	if err != nil {
		t.Fatal(err)
	}
	latNS, err = store.Namespace(statestore.NamespaceLatency)
	if err != nil {
		t.Fatal(err)
	}
	return store, entriesNS, latNS
}

// waitNSCount polls until the namespace holds n records — eviction writes
// drain through the shared async writer.
func waitNSCount(t *testing.T, ns *statestore.Namespace, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(ns.Entries()) == n {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("namespace record count = %d, want %d (async writer did not drain)", len(ns.Entries()), n)
}

// TestUnifiedSpillEvictPromote verifies the entries tier over a namespace
// view: eviction spills to the shared store and a memory miss promotes back.
func TestUnifiedSpillEvictPromote(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	c := New(
		config.LimitSettings{Mem: 2, Disk: 0}, config.LimitSettings{},
		entriesNS, nil,
	)
	put := func(name string) {
		c.Set(dnsutil.Canonical(name), dns.TypeA, dns.ClassINET, nil,
			[]dns.RR{aRR(dnsutil.Canonical(name), 300)}, nil, nil, false, 0)
	}
	put("evict-me.example.com")
	put("keep.example.com")
	put("third.example.com") // evicts "evict-me" → entries namespace

	waitNSCount(t, entriesNS, 1)
	entry, found, expired := c.Get("evict-me.example.com.", dns.TypeA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("spilled entry not served: found=%t expired=%t", found, expired)
	}
	if len(entry.ResponseWire) == 0 || len(entry.TTLOffsets) == 0 {
		t.Fatal("pre-packed wire missing after promote")
	}
	// Close drains the cache side only — the shared store stays owned by
	// the caller (an accepted enqueue proves the writer was not closed).
	if !c.spillW.Enqueue("probe", 1, 0, false, []byte{0}) {
		t.Fatal("shared writer closed by Cache.Close")
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestUnifiedSpillRestartWarmup verifies entries and latency both warm from
// the unified store's namespaces on reopen.
func TestUnifiedSpillRestartWarmup(t *testing.T) {
	store, entriesNS, latNS := unifiedCacheStore(t)
	c := New(
		config.LimitSettings{Mem: 1000, Disk: 0}, config.LimitSettings{Mem: 1000, Disk: 0},
		entriesNS, latNS,
	)
	for i := range 50 {
		name := dnsutil.Canonical("d" + string(rune('a'+i%26)) + ".example.com")
		c.Set(name, dns.TypeA, dns.ClassINET, nil,
			[]dns.RR{aRR(name, 300)}, nil, nil, false, 0)
	}
	c.UpdateLatency("192.0.2.1", 25)
	c.Flush() // everything to the namespaces (mem cap 1000 — nothing evicted)
	_ = c.Close()

	// Reopen with a mem cap of 10: the ten hottest entries load to memory;
	// the latency sample warms too.
	c2 := New(
		config.LimitSettings{Mem: 10, Disk: 0}, config.LimitSettings{Mem: 10, Disk: 0},
		entriesNS, latNS,
	)
	if c2.entryCount() != 10 {
		t.Fatalf("EntryCount after warmup = %d, want 10 (mem cap)", c2.entryCount())
	}
	if ts, ok := c2.LatencyLastProbe("192.0.2.1"); !ok || ts == 0 {
		t.Fatalf("latency sample not warmed: ts=%d ok=%t", ts, ok)
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestSpillOnlyOnExit pins the spill tier's contract — only an entry leaving
// memory is written.  Refreshing a resident key (prefetch / stale refresh
// call Set again) must not queue a disk write per refresh: under the old
// overwrite-fires-OnEvict rule each refresh rewrote the superseded record.
func TestSpillOnlyOnExit(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		_ = store.Close(ctx)
	}()
	c := New(config.LimitSettings{Mem: 2, Disk: 0}, config.LimitSettings{}, entriesNS, nil)
	set := func(name string, ttl uint32) {
		c.Set(name, dns.TypeA, dns.ClassINET, nil, []dns.RR{aRR(name, ttl)}, nil, nil, false, 0)
	}

	// Control: the entry evicted by the cap-2 limit does land on disk.
	set("evicted.example.com.", 300)
	set("cold.example.com.", 300)
	set("hot.example.com.", 300)
	waitNSCount(t, entriesNS, 1)

	for i := range 20 {
		set("hot.example.com.", uint32(300+i)) //nolint:gosec // G115: test TTL fits uint32
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	c.spillW.Drain(ctx)

	var keys []string
	for _, e := range entriesNS.Entries() {
		keys = append(keys, e.Key)
	}
	if len(keys) != 1 {
		t.Fatalf("spill records = %d (%q), want only the evicted entry — 20 refreshes of a resident key must not write", len(keys), keys)
	}
	if _, ok := decodeCacheKey(keys[0]); !ok {
		t.Fatalf("spill key %q does not decode", keys[0])
	}
}

// TestSpillStaleWindow verifies the spill-tier read semantics over the
// entries namespace: an entry within the RFC 8767 stale window serves
// (expired=true); past the window it is a miss and dropped from the index.
func TestSpillStaleWindow(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	c := New(config.LimitSettings{Mem: 100, Disk: 0}, config.LimitSettings{}, entriesNS, nil)
	putSpill := func(name string, ts int64) {
		key := cacheKey{qname: name, qtype: dns.TypeA, qclass: dns.ClassINET}
		msg := new(dns.Msg)
		dnsutil.SetQuestion(msg, name, dns.TypeA)
		msg.RecursionAvailable = true
		msg.Answer = []dns.RR{aRR(name, 300)}
		if err := msg.Pack(); err != nil {
			t.Fatal(err)
		}
		// Pre-packed BLOB (format 0x03) with an empty TTL offset table:
		// [0x03][scope 0][flags 0][0x00 0x00][wire].
		blob := append([]byte{cacheFormatPrePacked, 0x00, 0x00, 0x00, 0x00}, msg.Data...)
		if err := entriesNS.Put(key.encode(), ts, 300, false, blob); err != nil {
			t.Fatal(err)
		}
	}
	staleMaxAge := int64(config.DefaultStaleMaxAge)

	// Expired but within the RFC 8767 stale window → served (expired=true),
	// so the middleware can serve-stale.
	putSpill("stale.example.com.", log.NowUnix()-400)
	entry, found, expired := c.Get("stale.example.com.", dns.TypeA, dns.ClassINET, nil)
	if !found || !expired {
		t.Fatalf("within-window entry: found=%t expired=%t, want found+expired", found, expired)
	}
	if len(entry.ResponseWire) == 0 {
		t.Fatal("within-window entry wire missing")
	}

	// Past the stale window → miss, and dropped from the spill index.
	putSpill("gone.example.com.", log.NowUnix()-(300+staleMaxAge+10))
	if _, found, _ := c.Get("gone.example.com.", dns.TypeA, dns.ClassINET, nil); found {
		t.Fatal("past-window spill entry served")
	}
	if got := len(entriesNS.Entries()); got != 1 {
		t.Fatalf("past-window entry not dropped from the namespace index: %d", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestUnifiedFlushDBClear verifies FlushDB wipes the namespace view
// (tombstones) and the memory tier, without touching the shared writer.
func TestUnifiedFlushDBClear(t *testing.T) {
	store, entriesNS, latNS := unifiedCacheStore(t)
	c := New(
		config.LimitSettings{Mem: 10, Disk: 0}, config.LimitSettings{Mem: 10, Disk: 0},
		entriesNS, latNS,
	)
	name := dnsutil.Canonical("clear.example.com")
	c.Set(name, dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRR(name, 300)}, nil, nil, false, 0)
	c.UpdateLatency("192.0.2.9", 5)
	c.Flush()
	if got := len(entriesNS.Entries()); got != 1 {
		t.Fatalf("entries namespace before clear = %d, want 1", got)
	}
	if _, err := c.FlushDB("cache"); err != nil {
		t.Fatal(err)
	}
	if got := len(entriesNS.Entries()); got != 0 {
		t.Fatalf("entries namespace after clear = %d, want 0", got)
	}
	if _, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, nil); found {
		t.Fatal("entry served after FlushDB")
	}
	if _, err := c.FlushDB("latency"); err != nil {
		t.Fatal(err)
	}
	if got := len(latNS.Entries()); got != 0 {
		t.Fatalf("latency namespace after clear = %d, want 0", got)
	}
	if _, ok := c.LatencyLastProbe("192.0.2.9"); ok {
		t.Fatal("latency sample served after FlushDB")
	}
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestSpillHitNotPromotedWhenBucketCannotServe pins the promotion gate: a
// spill hit whose serve tolerance fails (RFC 7871 §7.3.1 case 3 — SCOPE
// finer than the candidate bucket) must not be promoted into memory.
// Promoting first paid the disk read plus a memory insert for an entry the
// lookup can never serve, and evicted a live entry to make room.
func TestSpillHitNotPromotedWhenBucketCannotServe(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	_ = store
	c := New(
		config.LimitSettings{Mem: 2, Disk: 0}, config.LimitSettings{},
		entriesNS, nil,
	)
	// §7.3.1 case 3: stored under the /16 bucket, SCOPE /24 — valid for
	// exactly-same-source queries only, so the /16 candidate of a /24
	// lookup finds it but must not serve (servesBucket false).
	qname := dnsutil.Canonical("scoped.example.com.")
	c.SetWithMeta(qname, dns.TypeA, dns.ClassINET, ecsV4(16), aAnswer(qname), nil, nil, false, 0, EntryMeta{Scope: 24})
	c.Set(dnsutil.Canonical("evict-a.example.com."), dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRR(dnsutil.Canonical("evict-a.example.com."), 300)}, nil, nil, false, 0)
	c.Set(dnsutil.Canonical("evict-b.example.com."), dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRR(dnsutil.Canonical("evict-b.example.com."), 300)}, nil, nil, false, 0)
	waitNSCount(t, entriesNS, 1) // the scoped entry is the one on disk

	// The /24 lookup's /16 fallback candidate finds the entry but cannot
	// serve it (SCOPE /24 is finer than bucket /16).
	if _, found, _ := c.Get(qname, dns.TypeA, dns.ClassINET, ecsV4(24)); found {
		t.Fatal("coarser-bucket candidate served a finer-scoped spill entry (RFC 7871 §7.3.1)")
	}
	// The failed candidate must not have promoted the entry into memory.
	lk := cacheKey{qname: qname, qtype: dns.TypeA, qclass: dns.ClassINET}
	lk.setECS(ecsV4(16))
	if _, ok := c.entries.Get(lk); ok {
		t.Fatal("unservable spill hit promoted into memory — the disk read bought an insert the gate then discarded")
	}
	// The exact-bucket lookup still serves from spill — and promotes: the
	// two-tier LRU contract (a hot entry evicted to disk returns on its
	// next lookup).  Deleting the promotion line after the gate turns this
	// assert red.
	if _, found, _ := c.Get(qname, dns.TypeA, dns.ClassINET, ecsV4(16)); !found {
		t.Fatal("matching-bucket lookup missed a scoped spill entry")
	}
	pk := cacheKey{qname: qname, qtype: dns.TypeA, qclass: dns.ClassINET}
	pk.setECS(ecsV4(16))
	if _, ok := c.entries.Get(pk); !ok {
		t.Fatal("serving spill hit was not promoted into memory — the two-tier LRU contract broken")
	}
}

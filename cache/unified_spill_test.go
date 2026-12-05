// Unified-state mode: the cache tiers over statestore namespace views
// (features.state_file) — warm/promote round trips, legacy import and the
// per-namespace FlushDB clear.
package cache

import (
	"context"
	"path/filepath"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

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
	c := NewUnified(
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
	c := NewUnified(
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
	c2 := NewUnified(
		config.LimitSettings{Mem: 10, Disk: 0}, config.LimitSettings{Mem: 10, Disk: 0},
		entriesNS, latNS,
	)
	if c2.EntryCount() != 10 {
		t.Fatalf("EntryCount after warmup = %d, want 10 (mem cap)", c2.EntryCount())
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

// TestUnifiedImportLegacy imports a legacy per-module spill file into the
// unified store and verifies the entries tier warms from the import.
func TestUnifiedImportLegacy(t *testing.T) {
	// Build the legacy entries file through the legacy path itself so the
	// records carry real cache keys and pre-packed blobs.
	legacyPath := filepath.Join(t.TempDir(), "cache.state_file")
	legacy := New(config.LimitSettings{Mem: 100, Disk: 0}, config.LimitSettings{}, legacyPath, "")
	name := dnsutil.Canonical("import.example.com")
	legacy.Set(name, dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRR(name, 300)}, nil, nil, false, 0)
	legacy.Flush()
	_ = legacy.Close()

	// Import into the unified store (the server's initUnifiedState does this
	// before the module warm-ups).
	store, entriesNS, _ := unifiedCacheStore(t)
	if _, err := statestore.ImportV2(store, statestore.NamespaceCache, legacyPath); err != nil {
		t.Fatal(err)
	}
	c := NewUnified(config.LimitSettings{Mem: 100, Disk: 0}, config.LimitSettings{}, entriesNS, nil)
	entry, found, _ := c.Get("import.example.com.", dns.TypeA, dns.ClassINET, nil)
	if !found {
		t.Fatal("imported entry not warmed into the unified cache")
	}
	if len(entry.ResponseWire) == 0 {
		t.Fatal("imported entry pre-packed wire missing")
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
	c := NewUnified(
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

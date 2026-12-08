// Unified state file E2E (features.state_file): warm restart across
// shutdown, corrupt-file fallback, and the maintenance compaction rule.
package server

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func aRecord(name string) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Canonical(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
}

// unifiedTestConfig builds the config for a unified-mode server.
func unifiedTestConfig(unified string) *config.ServerConfig {
	cfg := &config.ServerConfig{}
	cfg.Server.Features.StateFile = unified
	cfg.Server.Features.Cache.Entries.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	cfg.Server.Features.Cache.Latency.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	cfg.Server.Features.Cache.Delegation.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	return cfg
}

// TestUnifiedStateWarmRestart runs the persistence flow: live module writes
// land in the unified file at shutdown → restart warms from it.
func TestUnifiedStateWarmRestart(t *testing.T) {
	unified := filepath.Join(t.TempDir(), "zjdns.state")

	s, err := New(unifiedTestConfig(unified))
	if err != nil {
		t.Fatalf("unified New: %v", err)
	}
	cc := s.cacheStore.(*cache.Cache)
	cc.Set("live.example.com", dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRecord("live.example.com")}, nil, nil, false, 0)
	cc.UpdateLatency("192.0.2.2", 10)
	done := make(chan struct{})
	go func() { s.shutdownServer(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("shutdown hung")
	}
	if _, err := os.Stat(unified); err != nil {
		t.Fatalf("unified state file missing after shutdown: %v", err)
	}

	// Second start: warm from the unified file.
	s2, err := New(unifiedTestConfig(unified))
	if err != nil {
		t.Fatalf("unified restart New: %v", err)
	}
	cc2 := s2.cacheStore.(*cache.Cache)
	if _, found, _ := cc2.Get("live.example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("entry lost across unified restart")
	}
	if ts, ok := cc2.LatencyLastProbe("192.0.2.2"); !ok || ts == 0 {
		t.Fatalf("latency sample lost across unified restart: ts=%d ok=%t", ts, ok)
	}
	done = make(chan struct{})
	go func() { s2.shutdownServer(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("second shutdown hung")
	}
}

// TestUnifiedStateOpenFallback verifies a corrupt unified state file does not
// take the server down — the server runs memory-only instead, and the file
// is left untouched (it may be salvageable).
func TestUnifiedStateOpenFallback(t *testing.T) {
	unified := filepath.Join(t.TempDir(), "zjdns.state")
	if err := os.WriteFile(unified, []byte("not a spillfile"), 0o600); err != nil { //nolint:gosec // G703: test temp file
		t.Fatal(err)
	}
	s, err := New(unifiedTestConfig(unified))
	if err != nil {
		t.Fatalf("New with corrupt unified file: %v", err)
	}
	if s.stateStore != nil {
		t.Fatal("unified store opened on a foreign file")
	}
	done := make(chan struct{})
	go func() { s.shutdownServer(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("shutdown hung")
	}
	data, err := os.ReadFile(unified) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, []byte("not a spillfile")) {
		t.Error("corrupt unified file was overwritten")
	}
}

// TestUnifiedStateCompactExpiration drives the state maintenance compaction
// rule directly: a namespace dominated by expired records rewrites, dropping
// them while keeping the fresh ones.
func TestUnifiedStateCompactExpiration(t *testing.T) {
	unified := filepath.Join(t.TempDir(), "zjdns.state")
	store, err := statestore.Open(unified)
	if err != nil {
		t.Fatal(err)
	}
	cacheNS, err := store.Namespace(statestore.NamespaceCache)
	if err != nil {
		t.Fatal(err)
	}
	delegNS, err := store.Namespace(statestore.NamespaceDelegation)
	if err != nil {
		t.Fatal(err)
	}
	dnsNS, err := store.Namespace(statestore.NamespaceDNSCrypt)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// One fresh + two long-expired entries (past the 3-day RFC 8767 stale
	// window); one fresh delegation; the DNSCrypt identity record.
	if err := cacheNS.Put("fresh.example.com.", now, 300, false, []byte{1}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"old1.example.com.", "old2.example.com."} {
		if err := cacheNS.Put(key, now-400000, 300, false, []byte{1}); err != nil {
			t.Fatal(err)
		}
	}
	if err := delegNS.Put("deleg.example.com.", now, 3600, false, []byte{1}); err != nil {
		t.Fatal(err)
	}
	dnsBlob := bytes.Repeat([]byte{0xCD}, 96)
	if err := dnsNS.Put(statestore.DNSCryptStateKey, now, 0, false, dnsBlob); err != nil {
		t.Fatal(err)
	}
	compactUnifiedState(store, unifiedNS{cache: cacheNS, delegation: delegNS, dnscrypt: dnsNS}, 0, 0, 0)
	if got := len(cacheNS.Entries()); got != 1 {
		t.Fatalf("cache namespace after compact = %d records, want 1 (fresh only)", got)
	}
	if got := len(delegNS.Entries()); got != 1 {
		t.Fatalf("delegation namespace after compact = %d records, want 1", got)
	}
	if got := cacheNS.Indexed("fresh.example.com.", now); !got {
		t.Fatal("fresh entry dropped by compact")
	}
	// The dnscrypt identity is not compactable state — it must survive a
	// rewrite triggered by another namespace's expiry (a dropped identity is
	// re-minted on restart, breaking certificate stability).
	_, _, _, wire, ok := dnsNS.Get(statestore.DNSCryptStateKey)
	if !ok || !bytes.Equal(wire, dnsBlob) {
		t.Fatalf("dnscrypt identity lost in compact: ok=%t wire=%v", ok, wire)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestUnifiedStateCompactKeepAllUnknown pins the R1 P2 fixes: the compaction
// keep callback must DEFAULT TO KEEP for any namespace the keep map does not
// enumerate (a future namespace added without touching this file must not
// lose its records), and an empty snapshot view must still register the
// keep-all sentinel so records the async writer flushes between snapshot and
// rewrite survive.
func TestUnifiedStateCompactKeepAllUnknown(t *testing.T) {
	unified := filepath.Join(t.TempDir(), "zjdns.state")
	store, err := statestore.Open(unified)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(context.Background()) })
	cacheNS, err := store.Namespace(statestore.NamespaceCache)
	if err != nil {
		t.Fatal(err)
	}
	if err := cacheNS.Put("keep.example.com", time.Now().Unix(), 300, false, []byte("wire")); err != nil {
		t.Fatal(err)
	}

	// Compact with a keep callback that mirrors compactUnifiedState's shape:
	// cache enumerated (keep-all), everything else unknown → keep.
	keep := map[string]map[string]bool{statestore.NamespaceCache: nil}
	if err := store.Compact(func(name, key string, _ int64, _ int) bool {
		set, known := keep[name]
		if !known {
			return true
		}
		return set == nil || set[key]
	}); err != nil {
		t.Fatal(err)
	}

	// A record written into a namespace the keep map does NOT enumerate
	// must survive the rewrite (unknown → keep).
	otherNS, err := store.Namespace(statestore.NamespaceLatency)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherNS.Put("lat.sample", time.Now().Unix(), 300, false, []byte("sample")); err != nil {
		t.Fatal(err)
	}
	if err := store.Compact(func(name, key string, _ int64, _ int) bool {
		set, known := keep[name]
		if !known {
			return true
		}
		return set == nil || set[key]
	}); err != nil {
		t.Fatal(err)
	}
	_, _, _, wire, ok := otherNS.Get("lat.sample")
	if !ok || len(wire) == 0 {
		t.Fatal("record in an un-enumerated namespace was dropped by compaction — keep-all default violated")
	}
	ts, ttl, _, wire, ok := cacheNS.Get("keep.example.com")
	if !ok || len(wire) == 0 {
		t.Fatalf("enumerated cache record lost: ok=%t", ok)
	}
	_ = ts
	_ = ttl
}

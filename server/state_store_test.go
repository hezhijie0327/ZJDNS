// Unified state file E2E (features.state_file): legacy per-module state
// import + rename, unified-mode warm restart, and per-module records written
// through the module APIs.
package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/spillfile"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// legacyFixtures bundles the four legacy state file paths with the DNSCrypt
// blob pieces (the import is asserted against both).
type legacyFixtures struct {
	cachePath, latPath, delegPath, dnsPath string
	identity, windows                      []byte
}

func aRecord(name string) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Canonical(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
}

// legacyStateFixtures builds the four legacy per-module state files: entries
// and latency through the legacy cache path (real record formats), the
// delegation spill with one dummy record (import fidelity of the wire is the
// resolver package's concern — here the import+rename flow is), and the
// DNSCrypt identity file by hand.
func legacyStateFixtures(t *testing.T, dir string) legacyFixtures {
	t.Helper()
	var fx legacyFixtures

	// Legacy entries file with one real pre-packed record.
	fx.cachePath = filepath.Join(dir, "cache.state_file")
	legacy := cache.New(config.LimitSettings{Mem: 100, Disk: 0}, config.LimitSettings{}, fx.cachePath, "")
	legacy.Set("import.example.com", dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRecord("import.example.com")}, nil, nil, false, 0)
	legacy.Flush()
	_ = legacy.Close()

	// Legacy latency file with one sample.
	fx.latPath = filepath.Join(dir, "cache.latency.state_file")
	legacyLat := cache.New(config.LimitSettings{}, config.LimitSettings{Mem: 100, Disk: 0}, "", fx.latPath)
	legacyLat.UpdateLatency("192.0.2.1", 42)
	legacyLat.Flush()
	_ = legacyLat.Close()

	// Legacy delegation spill with one dummy record.
	fx.delegPath = filepath.Join(dir, "cache.delegation.state_file")
	deleg, err := spillfile.Create(fx.delegPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := deleg.Put("dummy.example.com.", 1, 3600, false, []byte("junk-wire")); err != nil {
		t.Fatal(err)
	}
	_ = deleg.Close()

	// Legacy DNSCrypt identity file: [1B ver][96B identity][2B len][windows].
	fx.dnsPath = filepath.Join(dir, "certificate.dnscrypt.state_file")
	fx.identity = bytes.Repeat([]byte{0xCD}, 96)
	fx.windows = []byte{0x01, 0x02, 0x03}
	buf := []byte{1}
	buf = append(buf, fx.identity...)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(fx.windows))) //nolint:gosec // G115: test blob is tiny
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, fx.windows...)
	if err := os.WriteFile(fx.dnsPath, buf, 0o600); err != nil { //nolint:gosec // G703: test temp file
		t.Fatal(err)
	}
	return fx
}

func assertRenamed(t *testing.T, legacyPaths []string) {
	t.Helper()
	for _, p := range legacyPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("legacy %s still present (not renamed after import)", p)
		}
		if _, err := os.Stat(p + ".imported"); err != nil {
			t.Errorf("imported marker %s.imported missing", p)
		}
	}
}

// unifiedTestConfig builds the config for a unified-mode server; the legacy
// paths stay configured as import sources (empty after the first start's
// rename — the import simply skips them).
func unifiedTestConfig(unified, cachePath, latPath, delegPath, dnsPath string) *config.ServerConfig {
	cfg := &config.ServerConfig{}
	cfg.Server.Features.StateFile = unified
	cfg.Server.Features.Cache.Entries.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	cfg.Server.Features.Cache.Entries.StateFile = cachePath
	cfg.Server.Features.Cache.Latency.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	cfg.Server.Features.Cache.Latency.StateFile = latPath
	cfg.Server.Features.Cache.Delegation.Limit = config.LimitSettings{Mem: 100, Disk: 0}
	cfg.Server.Features.Cache.Delegation.StateFile = delegPath
	cfg.Server.Certificate.DNSCrypt.StateFile = dnsPath
	return cfg
}

// TestUnifiedStateImportRestart runs the full migration flow: legacy files
// present → unified startup imports and renames them → modules warm from the
// import → live module writes land in the unified file → restart warms from
// it.
func TestUnifiedStateImportRestart(t *testing.T) {
	dir := t.TempDir()
	unified := filepath.Join(dir, "zjdns.state")
	fx := legacyStateFixtures(t, dir)

	// First start: import + warm.
	s, err := New(unifiedTestConfig(unified, fx.cachePath, fx.latPath, fx.delegPath, fx.dnsPath))
	if err != nil {
		t.Fatalf("unified New: %v", err)
	}
	cc := s.cacheStore.(*cache.Cache)
	if _, found, _ := cc.Get("import.example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("imported cache entry not warmed")
	}
	if ts, ok := cc.LatencyLastProbe("192.0.2.1"); !ok || ts == 0 {
		t.Fatalf("imported latency sample not warmed: ts=%d ok=%t", ts, ok)
	}
	assertRenamed(t, []string{fx.cachePath, fx.latPath, fx.delegPath, fx.dnsPath})

	// The DNSCrypt record holds identity||windows contiguously.
	_, _, _, wire, ok := s.stateNS.dnscrypt.Get(statestore.DNSCryptStateKey)
	if !ok {
		t.Fatal("dnscrypt state record missing after import")
	}
	want := append(append([]byte{}, fx.identity...), fx.windows...)
	if !bytes.Equal(wire, want) {
		t.Fatal("dnscrypt record wire mismatch after import")
	}

	// Live module writes land in the unified file at shutdown.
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

	// Second start: warm from the unified file (no legacy files anymore).
	s2, err := New(unifiedTestConfig(unified, fx.cachePath, fx.latPath, fx.delegPath, fx.dnsPath))
	if err != nil {
		t.Fatalf("unified restart New: %v", err)
	}
	cc2 := s2.cacheStore.(*cache.Cache)
	for _, name := range []string{"import.example.com.", "live.example.com."} {
		if _, found, _ := cc2.Get(name, dns.TypeA, dns.ClassINET, nil); !found {
			t.Fatalf("entry %s lost across unified restart", name)
		}
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
		if ts, ok := cc2.LatencyLastProbe(ip); !ok || ts == 0 {
			t.Fatalf("latency sample %s lost across unified restart", ip)
		}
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
// take the server down — the legacy per-module paths stay active.
func TestUnifiedStateOpenFallback(t *testing.T) {
	dir := t.TempDir()
	unified := filepath.Join(dir, "zjdns.state")
	if err := os.WriteFile(unified, []byte("not a spillfile"), 0o600); err != nil { //nolint:gosec // G703: test temp file
		t.Fatal(err)
	}
	cfg := unifiedTestConfig(unified, "", "", "", "")
	s, err := New(cfg)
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
	// The corrupt file must not be overwritten.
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
	dir := t.TempDir()
	unified := filepath.Join(dir, "zjdns.state")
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

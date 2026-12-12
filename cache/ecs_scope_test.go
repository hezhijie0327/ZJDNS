// ECS scope cache semantics (RFC 7871 §7.3.1/§7.3.2) and the compact-
// restored BLOB flag (RFC 9824 §5.1): metadata storage, family masking,
// serve tolerance, and spill round-trips.
package cache

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func ecsV4(pref uint8) *config.ECSOption {
	return &config.ECSOption{
		Family:       1,
		SourcePrefix: pref,
		Address:      netip.MustParseAddr("192.0.2.53").AsSlice(),
	}
}

func ecsV6(pref uint8) *config.ECSOption {
	return &config.ECSOption{
		Family:       2,
		SourcePrefix: pref,
		Address:      netip.MustParseAddr("2001:db8::1").AsSlice(),
	}
}

func aAnswer(name string) []dns.RR {
	return []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.7"),
	}}
}

func aaaaAnswer(name string) []dns.RR {
	return []dns.RR{&dns.AAAA{
		Hdr:  dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("2001:db8::7"),
	}}
}

func soaAuthority(name string) []dns.RR {
	return []dns.RR{&dns.SOA{
		Hdr:    dns.Header{Name: name, Class: dns.ClassINET, TTL: 3600},
		Ns:     "ns." + name,
		Mbox:   "hostmaster." + name,
		Minttl: 60,
	}}
}

// TestSetWithMeta_ScopeRecordedAndMasked pins RFC 7871 §7.3.1 cache-time
// recording: the authoritative's SCOPE rides the entry per address family,
// masked to the family's bit width; a scope without a keyed ECS prefix is
// recorded as 0 (the authoritative-silent case), and plain Set entries
// carry no scope at all.
func TestSetWithMeta_ScopeRecordedAndMasked(t *testing.T) {
	mc := testStore()
	defer func() { _ = mc.Close() }()

	name := "scope.example.com."
	mc.SetWithMeta(name, dns.TypeA, dns.ClassINET, ecsV4(24), aAnswer(name), nil, nil, false, 0, EntryMeta{Scope: 24})
	entry, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, ecsV4(24))
	if !found {
		t.Fatal("entry not found")
	}
	if entry.Scope != 24 {
		t.Fatalf("Scope = %d, want the authoritative's 24", entry.Scope)
	}

	// v4 masking: a scope beyond the family width cannot be stored.
	mc.SetWithMeta("mask4.example.com.", dns.TypeA, dns.ClassINET, ecsV4(24), aAnswer(name), nil, nil, false, 0, EntryMeta{Scope: 100})
	if entry, found, _ = mc.Get("mask4.example.com.", dns.TypeA, dns.ClassINET, ecsV4(24)); !found || entry.Scope != 32 {
		t.Fatalf("v4 scope mask: found=%t scope=%d, want 32", found, entry.Scope)
	}

	// v6: scopes up to 128 are stored as received.
	mc.SetWithMeta("mask6.example.com.", dns.TypeAAAA, dns.ClassINET, ecsV6(56), aaaaAnswer("mask6.example.com."), nil, nil, false, 0, EntryMeta{Scope: 100})
	if entry, found, _ = mc.Get("mask6.example.com.", dns.TypeAAAA, dns.ClassINET, ecsV6(56)); !found || entry.Scope != 100 {
		t.Fatalf("v6 scope: found=%t scope=%d, want 100", found, entry.Scope)
	}

	// No keyed ECS prefix → scope is meaningless, recorded as 0.
	mc.SetWithMeta("noscope.example.com.", dns.TypeA, dns.ClassINET, nil, aAnswer(name), nil, nil, false, 0, EntryMeta{Scope: 24})
	if entry, found, _ = mc.Get("noscope.example.com.", dns.TypeA, dns.ClassINET, nil); !found || entry.Scope != 0 {
		t.Fatalf("ECS-less scope: found=%t scope=%d, want 0", found, entry.Scope)
	}

	// Plain Set: no metadata at all.
	mc.Set("plain.example.com.", dns.TypeA, dns.ClassINET, ecsV4(24), aAnswer(name), nil, nil, false, 0)
	if entry, found, _ = mc.Get("plain.example.com.", dns.TypeA, dns.ClassINET, ecsV4(24)); !found || entry.Scope != 0 || entry.CompactRestored {
		t.Fatalf("plain Set: found=%t scope=%d compact=%t, want zero metadata", found, entry.Scope, entry.CompactRestored)
	}
}

// TestGet_ScopeServeTolerance pins the RFC 7871 §7.3.1/§7.3.2 serve
// tolerance on top of the existing ECS bucket/fallback keying: an entry
// whose authoritative scope is FINER than its bucket serves exact-key
// (same source prefix) lookups only, while entries with a coarser-or-equal
// scope (or a silent authoritative — scope 0) serve every bucket-matched
// lookup, fallback candidates included.
func TestGet_ScopeServeTolerance(t *testing.T) {
	name := "tol.example.com."

	build := func(scope uint8) *Cache {
		mc := testStore()
		t.Cleanup(func() { _ = mc.Close() })
		// Client queried with source prefix /16 → the entry lives in the
		// /16 bucket; the authoritative answered with `scope`.
		mc.SetWithMeta(name, dns.TypeA, dns.ClassINET, ecsV4(16), aAnswer(name), nil, nil, false, 0, EntryMeta{Scope: scope})
		return mc
	}

	t.Run("scope finer than bucket: exact hit serves, coarser fallback re-resolves", func(t *testing.T) {
		mc := build(24) // §7.3.1 case 3 shape: SCOPE > SOURCE < maximum
		if _, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, ecsV4(16)); !found {
			t.Fatal("exact-key hit (same source prefix) must serve")
		}
		if _, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, ecsV4(24)); found {
			t.Fatal("the /24 client's fallback hit must be refused — the /24-scoped answer does not cover the whole /16 bucket")
		}
	})

	t.Run("scope coarser than bucket: fallback hit serves", func(t *testing.T) {
		mc := build(8) // §7.3.1 case 1: valid across the whole bucket
		if _, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, ecsV4(24)); !found {
			t.Fatal("the /24 client within the /8-scoped answer must be served from cache")
		}
	})

	t.Run("authoritative silent: scope 0 serves every bucket match", func(t *testing.T) {
		mc := build(0)
		if _, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, ecsV4(24)); !found {
			t.Fatal("silent-authoritative entries serve fallback lookups (§7.3.1: general within the queried prefix)")
		}
		// The no-ECS key space stays separate (existing bucketing).
		if _, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, nil); found {
			t.Fatal("an ECS-keyed entry must not serve an ECS-less query")
		}
	})
}

// TestSetWithMeta_CompactFlagRoundTrip pins the RFC 9824 §5.1 compact-
// restored mark: stored with the entry, visible on Get, and preserved in
// the negative entry's rcode.
func TestSetWithMeta_CompactFlagRoundTrip(t *testing.T) {
	mc := testStore()
	defer func() { _ = mc.Close() }()

	name := "compact.example.com."
	mc.SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, nil, soaAuthority(name), nil, false, dns.RcodeNameError, EntryMeta{CompactRestored: true})
	entry, found, _ := mc.Get(name, dns.TypeA, dns.ClassINET, nil)
	if !found {
		t.Fatal("compact-restored negative entry not found")
	}
	if !entry.CompactRestored {
		t.Fatal("CompactRestored flag lost through the cache round trip")
	}
	if entry.WireRcode() != dns.RcodeNameError {
		t.Fatalf("WireRcode = %d, want NXDOMAIN baked into the cached wire", entry.WireRcode())
	}

	// The plain path stays unmarked.
	mc.Set("plain-nx.example.com.", dns.TypeA, dns.ClassINET, nil, nil, soaAuthority(name), nil, false, dns.RcodeNameError)
	if entry, found, _ = mc.Get("plain-nx.example.com.", dns.TypeA, dns.ClassINET, nil); !found || entry.CompactRestored {
		t.Fatalf("plain Set: found=%t compact=%t, want unmarked", found, entry.CompactRestored)
	}
}

// TestGet_SpillBlobMetadata verifies the 0x03 BLOB header metadata survives
// the spill tier: scope byte and compact flag are parsed back from a
// hand-built record exactly as the warm-up/promotion path sees them.
func TestGet_SpillBlobMetadata(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		if err := store.Close(ctx); err != nil {
			t.Errorf("state store close: %v", err)
		}
	})
	c := New(config.LimitSettings{Mem: 100, Disk: 0}, config.LimitSettings{}, entriesNS, nil)

	name := "spilled.example.com."
	key := cacheKey{qname: name, qtype: dns.TypeA, qclass: dns.ClassINET}
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, name, dns.TypeA)
	msg.RecursionAvailable = true
	msg.Rcode = dns.RcodeNameError
	msg.Ns = soaAuthority(name)
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	// [0x03][scope 24][flags: compact][0x00 0x00][wire].
	blob := append([]byte{cacheFormatPrePacked, 24, blobFlagCompact, 0x00, 0x00}, msg.Data...)
	if err := entriesNS.Put(key.encode(), log.NowUnix(), 300, false, blob); err != nil {
		t.Fatal(err)
	}

	entry, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, nil)
	if !found {
		t.Fatal("spilled record not found")
	}
	if entry.Scope != 24 {
		t.Fatalf("spill scope = %d, want 24", entry.Scope)
	}
	if !entry.CompactRestored {
		t.Fatal("spill compact flag lost")
	}
	if entry.WireRcode() != dns.RcodeNameError {
		t.Fatalf("spill WireRcode = %d, want NXDOMAIN", entry.WireRcode())
	}
}

// TestSetWithMeta_CompactNotIndexed pins the RFC 9824 §6 interaction with
// RFC 8020: a compact-restored NXDOMAIN must not enter the NXDOMAIN-cut
// index — serving a compact-restored denial as a subtree cut would hand
// the compact rcode to clients that never signaled CO.
func TestSetWithMeta_CompactNotIndexed(t *testing.T) {
	mc := testStore()
	defer func() { _ = mc.Close() }()

	name := "cut.example.com."
	mc.SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, nil, soaAuthority(name), nil, false, dns.RcodeNameError, EntryMeta{CompactRestored: true})

	if _, ok := mc.NegativeAncestor("sub." + name); ok {
		t.Fatal("compact-restored NXDOMAIN must not feed the RFC 8020 cut index")
	}

	// Control: a plain NXDOMAIN still cuts (existing semantics).
	mc.Set("plain.example.com.", dns.TypeA, dns.ClassINET, nil, nil, soaAuthority("plain.example.com."), nil, false, dns.RcodeNameError)
	if _, ok := mc.NegativeAncestor("sub.plain.example.com."); !ok {
		t.Fatal("plain NXDOMAIN lost its RFC 8020 cut")
	}
}

// TestGet_SpillPromotionKeepsScope pins RFC 7871 §7.3.2 across the spill
// round-trip: a case-3 entry (authoritative SCOPE finer than the keyed
// bucket) must keep refusing coarser-bucket fallback hits after
// eviction → spill → promotion.  A promotion that rebuilds the entry
// without the scope byte records scope 0, which never blocks — the
// restricted answer leaks across the subnet boundary on the first
// post-eviction read.
func TestGet_SpillPromotionKeepsScope(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		if err := store.Close(ctx); err != nil {
			t.Errorf("state store close: %v", err)
		}
	})
	c := New(config.LimitSettings{Mem: 1, Disk: 0}, config.LimitSettings{}, entriesNS, nil)

	name := "scoped-spill.example.com."
	// Original query: source /16; the authoritative answers SCOPE /20 — the
	// entry is restricted to that /20 inside the keyed /16 bucket.  (/16 is
	// a fallback-reachable bucket: a finer source query probes it via the
	// standard-prefix fallback chain, unlike the /24-capped exact keys.)
	c.SetWithMeta(dnsutil.Canonical(name), dns.TypeA, dns.ClassINET, ecsV4(16),
		aAnswer(name), nil, nil, false, 0, EntryMeta{Scope: 20})

	// Resident behavior: a /20 query on the same address misses its exact
	// key and falls back to the /16 bucket; scope 20 > bucket 16 must block.
	if _, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, ecsV4(20)); found {
		t.Fatal("resident scoped entry served a fallback hit its scope does not cover")
	}

	// Mem=1 makes the eviction deterministic: the next insert spills the
	// scoped entry.  Wait for the async writer.
	c.Set("evict-a.example.com.", dns.TypeA, dns.ClassINET, nil,
		aAnswer("evict-a.example.com."), nil, nil, false, 0)
	waitNSCount(t, entriesNS, 1)

	// The wire survives the round trip (exact hit always serves) — and the
	// returned Entry carries the scope byte from the BLOB.
	if entry, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, ecsV4(16)); !found || entry.Scope != 20 {
		t.Fatalf("promoted exact query found=%t scope=%d, want the round-tripped entry with scope 20", found, entry.Scope)
	}

	// The bucket gate must keep blocking: the promoted cacheEntry (the
	// serve-tolerance check reads the struct field, not the wire) would
	// serve with a lost scope byte.
	if _, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, ecsV4(20)); found {
		t.Fatal("promoted entry lost the scope byte — a /20-restricted answer leaked to the /16 bucket fallback")
	}
}

// TestSetWithMeta_ADSuppressedRoundTrip pins the RFC 5155 §9.2 flag across
// the full vertical: SetWithMeta records the AD-suppressed mark in the BLOB
// flags byte, Get decodes it back onto the Entry, and the spill BLOB (the
// flags byte rides the wire verbatim) keeps it across promotion.
func TestSetWithMeta_ADSuppressedRoundTrip(t *testing.T) {
	store, entriesNS, _ := unifiedCacheStore(t)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		if err := store.Close(ctx); err != nil {
			t.Errorf("state store close: %v", err)
		}
	})
	c := New(config.LimitSettings{Mem: 1, Disk: 0}, config.LimitSettings{}, entriesNS, nil)

	name := "ad-suppressed.example.com."
	c.SetWithMeta(dnsutil.Canonical(name), dns.TypeA, dns.ClassINET, nil,
		aAnswer(name), nil, nil, true, 0, EntryMeta{ADSuppressed: true})

	entry, found, _ := c.Get(name, dns.TypeA, dns.ClassINET, nil)
	if !found || !entry.Validated {
		t.Fatalf("entry found=%t validated=%t, want a validated entry", found, entry.Validated)
	}
	if !entry.ADSuppressed {
		t.Fatal("AD-suppressed mark lost in the memory round trip")
	}

	// Evict → spill → promote: the flags byte rides the stored BLOB.
	c.Set("evict.example.com.", dns.TypeA, dns.ClassINET, nil,
		aAnswer("evict.example.com."), nil, nil, false, 0)
	waitNSCount(t, entriesNS, 1)
	entry, found, _ = c.Get(name, dns.TypeA, dns.ClassINET, nil)
	if !found || !entry.ADSuppressed {
		t.Fatalf("promoted entry found=%t adSuppressed=%t, want the mark preserved across spill", found, entry.ADSuppressed)
	}

	// Control: a plain validated entry carries no mark.
	c.SetWithMeta("plain.example.com.", dns.TypeA, dns.ClassINET, nil,
		aAnswer("plain.example.com."), nil, nil, true, 0, EntryMeta{})
	if entry, found, _ = c.Get("plain.example.com.", dns.TypeA, dns.ClassINET, nil); !found || entry.ADSuppressed {
		t.Fatalf("plain validated entry adSuppressed=%t, want false", entry.ADSuppressed)
	}
}

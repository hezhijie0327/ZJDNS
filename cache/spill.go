// Spill-file loading, promotion, and store accessors for the two-tier
// cache (entries + latency) over namespaces of the unified state file.
package cache

import (
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/statestore"
	"zjdns/internal/ttl"
)

// loadEntriesNS enables the entries disk tier on a namespace view of the
// unified state file (nil view = memory-only).
func (s *Cache) loadEntriesNS(ns *statestore.Namespace, maxEntries int) {
	if ns == nil {
		return
	}
	s.spill = ns

	// Single-pass warm-up: top-maxEntries newest records, wires read by
	// exact offset (see Store.Warm).  Stale records are skipped in-memory —
	// their disk weight is reclaimed by the periodic compaction.
	warmed, onDisk := ns.Warm(maxEntries, func(ts int64, entryTTL int) bool {
		return ttl.CanServeExpired(ts, entryTTL, config.DefaultStaleMaxAge)
	})
	for _, w := range warmed {
		// Coldest first so the hottest entry ends up at the LRU front.
		// Keys were encoded by cacheKey.encode on eviction; undecodable
		// (foreign) records stay unread until compaction.
		key, ok := decodeCacheKey(w.Key)
		if !ok {
			continue
		}
		s.entries.Set(key, &cacheEntry{msgWire: w.Wire, ts: w.Ts, ttl: w.Ttl, validated: w.Validated, scope: spillScope(w.Wire)})
	}
	// Spill-on-evict registers after the warm-up load (load-time evictions
	// must not re-spill) and queues writes: OnEvict runs under the entries
	// mutex.  Queue-full drops are counted and re-derivable.
	s.spillW = ns.AsyncWriter()
	s.entries.SetOnEvict(s.entriesEvictFunc())
	log.Infof("CACHE: spill store ready: %d records on disk, %d loaded to memory", onDisk, len(warmed))
}

// entriesEvictFunc builds the spill-on-evict callback: a fresh, still-servable
// entry is enqueued to the async writer.  One builder for both registration
// sites (warm-up load and the FlushDB re-registration) so eviction
// persistence cannot drift from the warm-up's eligibility rule.
func (s *Cache) entriesEvictFunc() func(cacheKey, *cacheEntry) {
	return func(key cacheKey, ce *cacheEntry) {
		if ce.ts > 0 && ttl.CanServeExpired(ce.ts, ce.ttl, config.DefaultStaleMaxAge) {
			s.spillW.Enqueue(key.encode(), ce.ts, ce.ttl, ce.validated, ce.msgWire)
		}
	}
}

// spillScope extracts the RFC 7871 §7.3.1 scope byte from a spill BLOB —
// the serve-tolerance gate reads the cacheEntry field, so a promotion that
// skips it records scope 0 (which never blocks) and a restricted answer
// leaks across the subnet boundary on the first post-eviction read.
func spillScope(wire []byte) uint8 {
	if len(wire) >= 3 && wire[0] == cacheFormatPrePacked {
		return wire[1]
	}
	return 0
}

// getFromSpill reads a spill record by key and promotes it to memory.  An
// expired record is dropped from the index (the file record lingers until
// compaction).  Returns (entry, false) on miss or expiry.
func (s *Cache) getFromSpill(key cacheKey) (*cacheEntry, bool) {
	ce, ok := s.readSpill(key)
	if !ok {
		return nil, false
	}
	s.entries.Set(key, ce)
	return ce, true
}

// readSpill resolves one record from the spill tier without promoting it:
// the wire is re-read per lookup and the entry stays disk-only.  Get uses
// this form so a candidate whose serve tolerance fails (RFC 7871 §7.3.1)
// pays the disk read but no memory insert — the caller promotes only after
// the gate passes; exact-key readers (GetTypes) use getFromSpill, whose
// hit always serves.
func (s *Cache) readSpill(key cacheKey) (*cacheEntry, bool) {
	enc := key.encode()
	ts, entryTTL, validated, wire, ok := s.spill.Get(enc)
	if !ok {
		return nil, false
	}
	if !ttl.CanServeExpired(ts, entryTTL, config.DefaultStaleMaxAge) {
		s.spill.Delete(enc)
		return nil, false
	}
	return &cacheEntry{msgWire: wire, ts: ts, ttl: entryTTL, validated: validated, scope: spillScope(wire)}, true
}

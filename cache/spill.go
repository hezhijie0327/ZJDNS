// Spill-file loading, promotion, and store accessors for the two-tier
// cache (entries + latency).
package cache

import (
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/spillfile"
	"zjdns/internal/statestore"
	"zjdns/internal/ttl"
)

// loadSpill opens the legacy entries spill store and warms memory with its
// hottest entries.  On failure (foreign/corrupt file) the disk tier is
// disabled — the cache still works, just single-tier.
func (s *Cache) loadSpill(path string, diskCap, maxEntries int) {
	if path == "" {
		return
	}
	spill, err := spillfile.Open(path)
	if err != nil {
		log.Warnf("CACHE: spill store open failed (disk tier disabled): %v", err)
		return
	}
	s.initEntriesDisk(spill, spillfile.NewAsyncWriter(spill), diskCap, maxEntries)
}

// loadEntriesNS enables the entries disk tier on a namespace view of the
// unified state file (nil view = memory-only).
func (s *Cache) loadEntriesNS(ns *statestore.Namespace, diskCap, maxEntries int) {
	if ns == nil {
		return
	}
	s.initEntriesDisk(ns, ns.AsyncWriter(), diskCap, maxEntries)
}

// initEntriesDisk warms memory with the disk tier's hottest entries and
// registers spill-on-evict — shared by the legacy per-module file and the
// unified namespace mode.
func (s *Cache) initEntriesDisk(store diskStore, queue diskWriter, diskCap, maxEntries int) {
	s.spill = store
	s.spillCap = diskCap

	// Single-pass warm-up: top-maxEntries newest records, wires read by
	// exact offset (see Store.Warm).  Stale records are skipped in-memory —
	// their disk weight is reclaimed by the periodic compaction.
	warmed, onDisk := store.Warm(maxEntries, func(ts int64, entryTTL int) bool {
		return ttl.CanServeExpired(ts, entryTTL, config.DefaultStaleMaxAge)
	})
	for _, w := range warmed {
		// Coldest first so the hottest entry ends up at the LRU front.
		// Keys were encoded by cacheKey.encode on eviction; undecodable
		// (pre-struct-key legacy) records stay unread until compaction.
		key, ok := decodeCacheKey(w.Key)
		if !ok {
			continue
		}
		s.entries.Set(key, &cacheEntry{msgWire: w.Wire, ts: w.Ts, ttl: w.Ttl, validated: w.Validated})
	}
	// Spill-on-evict registers after the warm-up load (load-time evictions
	// must not re-spill) and queues writes: OnEvict runs under the entries
	// mutex.  Queue-full drops are counted and re-derivable.
	s.spillW = queue
	s.entries.SetOnEvict(func(key cacheKey, ce *cacheEntry) {
		if ce.ts > 0 && ttl.CanServeExpired(ce.ts, ce.ttl, config.DefaultStaleMaxAge) {
			s.spillW.Enqueue(key.encode(), ce.ts, ce.ttl, ce.validated, ce.msgWire)
		}
	})
	log.Infof("CACHE: spill store ready: %d records on disk, %d loaded to memory", onDisk, len(warmed))
}

// getFromSpill reads a spill record by key and promotes it to memory.  An
// expired record is dropped from the index (the file record lingers until
// compaction).  Returns (entry, false) on miss or expiry.
func (s *Cache) getFromSpill(key cacheKey) (*cacheEntry, bool) {
	enc := key.encode()
	ts, entryTTL, validated, wire, ok := s.spill.Get(enc)
	if !ok {
		return nil, false
	}
	if !ttl.CanServeExpired(ts, entryTTL, config.DefaultStaleMaxAge) {
		s.spill.Delete(enc)
		return nil, false
	}
	ce := &cacheEntry{msgWire: wire, ts: ts, ttl: entryTTL, validated: validated}
	s.entries.Set(key, ce)
	return ce, true
}

// SpillStore returns the legacy entries spill store, nil when the entries
// tier runs memory-only or on the unified state file (whose compaction is
// owned by the server's single-pass state maintenance).
func (s *Cache) SpillStore() *spillfile.Store {
	f, _ := s.spill.(*spillfile.Store)
	return f
}

// SpillCap returns the entries spill record cap (≤0 = unbounded).
func (s *Cache) SpillCap() int { return s.spillCap }

// LatencySpillStore returns the legacy latency spill store, nil when the
// latency tier runs memory-only or on the unified state file.
func (s *Cache) LatencySpillStore() *spillfile.Store {
	f, _ := s.spillLat.(*spillfile.Store)
	return f
}

// LatencySpillCap returns the latency spill record cap (≤0 = unbounded).
func (s *Cache) LatencySpillCap() int { return s.spillLatCap }

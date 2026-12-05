// Cache core: the Store implementation struct, construction (two-tier
// wiring), lifecycle (Close/Flush) and entry counters.
package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/spillfile"
	"zjdns/internal/statestore"
	"zjdns/internal/stats"
	"zjdns/internal/ttl"
)

// diskStore is the disk-tier record interface shared by *spillfile.Store
// (legacy per-module state files) and *statestore.Namespace (views of the
// unified multi-namespace state file).  Signatures follow spillfile.Store.
type diskStore interface {
	Get(key string) (ts int64, ttl int, validated bool, wire []byte, ok bool)
	Put(key string, ts int64, ttl int, validated bool, wire []byte) error
	Delete(key string)
	Indexed(key string, ts int64) bool
	Clear() error
	Warm(topN int, keep func(ts int64, ttl int) bool) (entries []spillfile.WarmEntry, live int)
}

// diskWriter is the async eviction-write queue shared by
// spillfile.AsyncWriter (legacy per-module files) and statestore.Writer
// (the unified store's shared writer view).
type diskWriter interface {
	Enqueue(key string, ts int64, ttl int, validated bool, wire []byte) bool
	Drain(ctx context.Context)
}

// Cache is an in-memory DNS response cache backed by an LRU map, with an
// optional disk spill tier.  It implements the Store interface.

type Cache struct {
	entries    *lrumap.Map[cacheKey, *cacheEntry] // cache key → entry
	maxEntries int
	statsMgr   *stats.Journal // in-memory query stats + per-RCODE top-N journal

	// spill is the second-tier disk store: evicted-but-fresh entries land
	// here and are promoted back on a memory miss.  nil when no state_file
	// (or unified state file) is configured (single-tier mode).
	spill    diskStore
	spillCap int // spill file record cap (≤0 = unbounded)

	// spillW drains eviction writes off the entries-mutex: OnEvict runs
	// under the lrumap lock, where a synchronous WriteAt froze every
	// concurrent Get/Set for the IO duration.
	spillW diskWriter

	// hasLatencyData gates sortAnswerByLatency: when false (no latency data has
	// ever been written), the per-hit latency lookup is skipped entirely.
	hasLatencyData atomic.Bool

	// latencyGen is the latency-table generation: bumped on material
	// UpdateLatency changes so per-entry
	// sorted-wire caches can detect staleness without re-reading the
	// latency map.
	latencyGen atomic.Uint64

	// latencies holds per-IP latency data — written by background latency
	// probes, read on the cache-hit hot path (sortAnswerByLatency).  LRU-
	// bounded (latencyMax), TTL-expired lazily on read and physically
	// cleaned by CleanupLatency.
	latencies  *lrumap.Map[string, latEntry]
	latencyMax int

	// spillLat is the latency-table spill tier (same role as spill).
	spillLat    diskStore
	spillLatCap int

	// spillLatW drains latency-tier eviction writes (same reason as spillW).
	spillLatW diskWriter

	// nsecZones is the RFC 8198 aggressive-negative index: per-zone tables of
	// RRSIG-verified NSEC/NSEC3 denial intervals (nsec.go).  Memory-only — a
	// restart re-learns ranges as fresh validated negatives resolve.  Reads
	// take nsecMu.RLock and work on copy-on-written, immutable interval
	// slices; writes replace tables under the write lock.
	nsecMu    sync.RWMutex
	nsecZones map[nsecZoneKey]*nsecZone
	// nsecWild tables are guarded by nsecMu and copy-on-written like the
	// interval tables (RFC 8198 §5.3 cache-deduced wildcard expansions).
	nsecWild map[wildcardZoneKey]*wildcardTable

	// nsecTLD indexes nsecZones by the apex's rightmost two labels so the
	// miss-path zone pick never scans every table.  Rebuilt wholesale under
	// nsecMu.Lock on table mutations; read lock-free (the map and the zones
	// are copy-on-write immutable).
	nsecTLD atomic.Pointer[map[string][]*nsecZone]

	// nxNames indexes cached NXDOMAIN names for the RFC 8020 cut: a denied
	// name denies its whole subtree (nxdomain.go).
	nxNames *lrumap.Map[string, nxEntry]

	closeOnce sync.Once
}

const (
	defaultStaleMaxAge  = int64(config.DefaultStaleMaxAge)
	maxLatencyLookupIPs = 64 // cap batched IPs per latency lookup
	decompressBufCap    = 4096

	// cacheFormatPrePacked is the BLOB format marker for pre-packed response
	// wire with TTL offset table (format 0x02).
	cacheFormatPrePacked = 0x02

	// dnssecFlagMask is the top bit of the 2-byte num_offsets field in the
	// pre-packed BLOB (bit 7 of msgWire[1]): set when the wire carries
	// DNSSEC record types.  The remaining 15 bits hold the offset count.
	dnssecFlagMask = 0x8000

	// maxSortedWireCache bounds the per-entry latency-sorted wire cache:
	// responses above this size skip caching (a second copy would double
	// large-entry memory) and re-sort per hit instead.
	maxSortedWireCache = 1024

	// maxTTLOffsets caps pooled TTL-offset slices: responses beyond this RR
	// count allocate fresh instead of growing the pool entry.  16 made every
	// DNSSEC response (RRSIG per RRset: 30+ RRs routinely) miss the pool and
	// allocate per hit; 2 bytes per offset keeps 256 offsets at 512B.
	maxTTLOffsets = 256
)

// New creates a two-tier cache with the given entry and latency capacities
// (<= 0 applies the config defaults).  A non-empty spill path enables the
// disk tier for that store: the spill file is opened and its hottest
// entries (by store timestamp) are loaded into memory, up to the mem cap;
// the rest stay on disk and are promoted back on a memory miss.
func New(entriesLimit, latencyLimit config.LimitSettings, spillPath, latencySpillPath string) *Cache {
	c := newCache(entriesLimit, latencyLimit)
	c.loadSpill(spillPath, entriesLimit.Disk, c.maxEntries)
	c.loadLatencySpill(latencySpillPath, latencyLimit.Disk, c.latencyMax)
	return c
}

// NewUnified creates the two-tier cache over namespaces of the unified
// multi-namespace state file (features.state_file): entriesNS backs the
// entries tier and latencyNS the latency tier (nil view = memory-only
// tier).  The shared store file is owned by the caller — Close drains the
// in-flight writes but never closes it.
func NewUnified(entriesLimit, latencyLimit config.LimitSettings, entriesNS, latencyNS *statestore.Namespace) *Cache {
	c := newCache(entriesLimit, latencyLimit)
	c.loadEntriesNS(entriesNS, entriesLimit.Disk, c.maxEntries)
	c.loadLatencyNS(latencyNS, latencyLimit.Disk, c.latencyMax)
	return c
}

// newCache builds the memory tiers shared by New and NewUnified.
func newCache(entriesLimit, latencyLimit config.LimitSettings) *Cache {
	maxEntries := entriesLimit.Mem
	if maxEntries <= 0 {
		maxEntries = config.DefaultMaxCacheEntries
	}
	latencyMax := latencyLimit.Mem
	if latencyMax <= 0 {
		latencyMax = config.DefaultMaxLatencyEntries
	}
	c := &Cache{
		// Sharded: every query's Get/Set (hit or miss) touches these maps —
		// a single LRU mutex serialised the whole server at high QPS.
		entries:    lrumap.NewShardedWithHash[cacheKey, *cacheEntry](maxEntries, hashCacheKey),
		maxEntries: maxEntries,
		statsMgr:   stats.NewJournal(0),
		latencies:  lrumap.NewSharded[string, latEntry](latencyMax),
		latencyMax: latencyMax,
	}
	c.initNXDOMAINNames()
	return c
}

// Close flushes and closes the spill stores (the in-memory LRUs need no
// cleanup).  Idempotent — a second Close returns nil instead of
// os.ErrClosed from the spill stores.
func (s *Cache) Close() error {
	var err error
	s.closeOnce.Do(func() {
		// Let in-flight eviction writes land first (bounded): writes still
		// queued must reach the store before it closes.  Drain keeps the
		// writers usable — the unified mode's shared writer is closed by
		// its owner, and Flush→Close stays idempotent.
		drainCtx, drainCancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer drainCancel()
		if s.spillW != nil {
			s.spillW.Drain(drainCtx)
		}
		if s.spillLatW != nil {
			s.spillLatW.Drain(drainCtx)
		}
		err = s.closeSpillFiles(drainCtx)
	})
	return err
}

// closeSpillFiles closes the legacy per-module spill files and joins their
// writer goroutines.  The unified store's shared file and writer are closed
// by their owner (the server's shutdown), so the namespace views are left
// untouched.
func (s *Cache) closeSpillFiles(drainCtx context.Context) error {
	if w, ok := s.spillW.(*spillfile.AsyncWriter); ok {
		w.Close(drainCtx)
	}
	if w, ok := s.spillLatW.(*spillfile.AsyncWriter); ok {
		w.Close(drainCtx)
	}
	var err error
	if f, ok := s.spill.(*spillfile.Store); ok {
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}
	if f, ok := s.spillLat.(*spillfile.Store); ok {
		if e := f.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// Flush pushes every in-memory entry to its spill store (skipping records
// already on disk unchanged) and fsyncs — called at shutdown so a restart
// warms from disk.  No-op without a disk tier.
func (s *Cache) Flush() {
	// Drain the async writers first so the Indexed check below sees the
	// queued eviction writes; bounded by the shutdown timeout — a stalled
	// disk must not hang shutdown indefinitely.
	drainCtx, drainCancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
	defer drainCancel()
	if s.spillW != nil {
		s.spillW.Drain(drainCtx)
	}
	if s.spillLatW != nil {
		s.spillLatW.Drain(drainCtx)
	}
	// Snapshot the maps under their locks, run the disk IO outside them —
	// Flush overlaps the drain window where in-flight queries still look
	// up the cache (holding the lock per entry stalled them all).
	if s.spill != nil {
		type row struct {
			key cacheKey
			ce  *cacheEntry
		}
		var rows []row
		s.entries.Range(func(key cacheKey, ce *cacheEntry) bool {
			rows = append(rows, row{key, ce})
			return true
		})
		spillFails := 0
		for _, r := range rows {
			if r.ce.ts > 0 && ttl.CanServeExpired(r.ce.ts, r.ce.ttl, config.DefaultStaleMaxAge) && !s.spill.Indexed(r.key.encode(), r.ce.ts) {
				if err := s.spill.Put(r.key.encode(), r.ce.ts, r.ce.ttl, r.ce.validated, r.ce.msgWire); err != nil {
					// A failed final flush silently loses cache warmth
					// across restarts — Warn the first failure (disk
					// full fails every entry; sample the rest).
					if spillFails == 0 {
						log.Warnf("CACHE: spill flush error: %v", err)
					}
					spillFails++
				}
			}
		}
		if spillFails > 1 {
			log.Warnf("CACHE: spill flush: %d entries failed in total", spillFails)
		}
	}
	if s.spillLat != nil {
		type row struct {
			key string
			e   latEntry
		}
		var rows []row
		s.latencies.Range(func(key string, e latEntry) bool {
			rows = append(rows, row{key, e})
			return true
		})
		for _, r := range rows {
			if r.e.lastProbe > 0 && !s.spillLat.Indexed(r.key, r.e.lastProbe) {
				if err := s.spillLat.Put(r.key, r.e.lastProbe, 0, false, marshalLatency(r.e)); err != nil {
					log.Debugf("CACHE: latency spill flush %s: %v", r.key, err)
				}
			}
		}
	}
	// Best-effort fsync of the legacy per-module files (the unified store's
	// file fsyncs at its owner's Close).  _ = error: Close reports hard
	// errors.
	if f, ok := s.spill.(*spillfile.Store); ok {
		_ = f.Flush()
	}
	if f, ok := s.spillLat.(*spillfile.Store); ok {
		_ = f.Flush()
	}
}

// EntryCount returns the number of cached entries.
func (s *Cache) EntryCount() int { return s.entries.Len() }

// LatencyCount returns the number of per-IP latency entries.
func (s *Cache) LatencyCount() int { return s.latencies.Len() }

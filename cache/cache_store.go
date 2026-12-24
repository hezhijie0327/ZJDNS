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
	"zjdns/internal/statestore"
	"zjdns/internal/stats"
	"zjdns/internal/ttl"
)

// Cache is an in-memory DNS response cache backed by an LRU map, with an
// optional disk spill tier (namespaces of the unified state file).  It
// implements the Store interface.
type Cache struct {
	entries    *lrumap.Map[cacheKey, *cacheEntry] // cache key → entry
	maxEntries int
	statsMgr   *stats.Journal // in-memory query stats + per-RCODE top-N journal

	// spill is the second-tier disk store: evicted-but-fresh entries land
	// here and are promoted back on a memory miss.  nil when no unified
	// state file is configured (single-tier mode).
	spill *statestore.Namespace

	// spillW drains eviction writes off the entries-mutex: OnEvict runs
	// under the lrumap lock, where a synchronous WriteAt froze every
	// concurrent Get/Set for the IO duration.
	spillW *statestore.Writer

	// hasLatencyData gates sortAnswerByLatency: when false (no latency data has
	// ever been written), the per-hit latency lookup is skipped entirely.
	hasLatencyData atomic.Bool

	// latencyGen is the latency-table generation: bumped on material
	// UpdateLatency changes so per-entry sorted-wire caches can detect
	// staleness without re-reading the latency map.
	latencyGen atomic.Uint64

	// latencies holds per-IP latency data — written by background latency
	// probes, read on the cache-hit hot path (sortAnswerByLatency).  LRU-
	// bounded (latencyMax), TTL-expired lazily on read and physically
	// cleaned by CleanupLatency.
	latencies  *lrumap.Map[string, latEntry]
	latencyMax int

	// spillLat is the latency-table spill tier (same role as spill).
	spillLat *statestore.Namespace

	// spillLatW drains latency-tier eviction writes (same reason as spillW).
	spillLatW *statestore.Writer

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
	// wire with TTL offset table (format 0x03: [0x03][scope][flags][2:
	// num_offsets][offsets][wire]).  0x02 rows written by older versions are
	// rejected as corrupt on read — single-version formats, never migrated.
	cacheFormatPrePacked = 0x03

	// blobFlagCompact / blobFlagDNSSEC / blobFlagADSuppressed are the flags
	// byte of the 0x03 BLOB header: bit 7 marks an NXDOMAIN restored from a
	// compact answer's NXNAME signal (RFC 9824 §5.1), bit 6 set when the
	// wire carries DNSSEC record types (precomputed so the DO=0 serve gate
	// skips the wire scan), bit 5 marks a validated entry whose RFC 5155
	// §9.2 AD eligibility the proof denies (serving keeps the AD bit off).
	blobFlagCompact      = 0x80
	blobFlagDNSSEC       = 0x40
	blobFlagADSuppressed = 0x20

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

// New creates a two-tier cache over namespaces of the unified multi-namespace
// state file (features.state_file): entriesNS backs the entries tier and
// latencyNS the latency tier (nil view = memory-only tier).  The shared store
// file is owned by the caller — Close drains the in-flight writes but never
// closes it.
func New(entriesLimit, latencyLimit config.LimitSettings, entriesNS, latencyNS *statestore.Namespace) *Cache {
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
	c.loadEntriesNS(entriesNS, c.maxEntries)
	c.loadLatencyNS(latencyNS, c.latencyMax)
	return c
}

// Close drains the in-flight eviction writes (bounded).  Idempotent.  The
// unified state file itself is closed by its owner (the server's shutdown).
func (s *Cache) Close() error {
	s.closeOnce.Do(func() {
		// Let in-flight eviction writes land first (bounded): writes still
		// queued must reach the store before the owner closes it.  Drain
		// keeps the writers usable — Flush→Close stays idempotent.
		drainCtx, drainCancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer drainCancel()
		if s.spillW != nil {
			s.spillW.Drain(drainCtx)
		}
		if s.spillLatW != nil {
			s.spillLatW.Drain(drainCtx)
		}
	})
	return nil
}

// Flush pushes every in-memory entry to its spill namespace (skipping
// records already on disk unchanged) — called at shutdown so a restart
// warms from disk.  No-op without a disk tier.  The unified store's file
// fsyncs at its owner's Close.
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
						log.Warnf("CACHE: spill flush failed: %v", err)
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
					log.Debugf("CACHE: latency spill flush %s failed: %v", r.key, err)
				}
			}
		}
	}
}

// entryCount returns the number of cached entries.
func (s *Cache) entryCount() int { return s.entries.Len() }

// latencyCount returns the number of per-IP latency entries.
func (s *Cache) latencyCount() int { return s.latencies.Len() }

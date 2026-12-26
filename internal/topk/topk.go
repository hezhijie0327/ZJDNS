// Package topk provides a generic, concurrent-safe bounded map that tracks
// per-key uint64 counters and retains the highest-count entries.
//
// It complements lrumap (access-time LRU eviction): when the map reaches
// capacity, the entry with the LOWEST count is evicted, so entries that were
// hot in the past but idle recently are kept. This is the right policy for
// "top-N by frequency" use cases (per-RCODE domain debug journals, stats
// dashboards), where lrumap's access-time eviction would drop long-lived
// high-count keys in favour of one-off newcomers.
//
// The map is internally sharded (16 shards for string keys) and each entry
// carries its own atomic counter, so Inc from concurrent queries neither
// serialises on a shard mutex nor collapses onto one shard when a single
// hot key dominates (a popular domain flood shares one key and therefore
// one shard — only the counter's cache line is shared, never a critical
// section).  Inc is the per-query stats hot path.
//
// Inc is O(1).  On overflow one O(N) scan evicts a batch (1/16 of the
// shard) of the lowest-count entries, so a flood of one-off keys costs one
// scan per batch of newcomers rather than one per newcomer; when every
// count is distinct the batch is a single entry and the scan repeats.
// TopN sorts on demand (O(N log N)) — it is for periodic/administrative reads,
// not the hot path.
package topk

import (
	"hash/maphash"
	"slices"
	"sync"
	"sync/atomic"
)

// Entry is a single (key, count) pair returned by TopN, ordered by count
// descending.
type Entry[K comparable] struct {
	Key   K
	Count uint64
}

// counter is one key's atomic count — the only state concurrent Inc calls
// share for a hot key.
type counter struct {
	n atomic.Uint64
}

// shard is one lock-slice of the counter map. n mirrors len(m) atomically
// so Len and empty-map fast paths need no locks.
type shard[K comparable] struct {
	mu       sync.RWMutex
	m        map[K]*counter
	n        atomic.Int64
	capacity int
}

// paddedShard keeps neighbouring shards off each other's cache lines. The
// shards live in one contiguous array and the shard struct is ~48 bytes, so
// on a 128-byte-line CPU several mutexes share a line and concurrent Inc
// calls on DIFFERENT shards flip the line between cores — the dominant cost
// of the per-query stats path under load. The pad makes one shard span
// multiple lines; capacity (int) stays readable without dereference.
type paddedShard[K comparable] struct {
	shard[K]
	_ [64]byte
}

// Map is a bounded counter map with lowest-count eviction.
// The zero value is not usable; use New to create one.
type Map[K comparable] struct {
	shards  [shardCount]paddedShard[K]
	hashKey func(K) uint64 // nil for non-string keys → a single shard
}

// defaultCapacity is applied when New receives a capacity <= 0.
const defaultCapacity = 1000

// shardCount is the number of internal shards; a power of two so the shard
// pick is a mask. Each shard gets capacity/shardCount of the total budget, so
// aggregate eviction semantics stay approximately the same as the unsharded
// map (lowest-count eviction per shard).
const shardCount = 16

// evictBatchDivisor sets the overflow batch: one scan drops
// capacity/evictBatchDivisor lowest-count entries of the shard.
const evictBatchDivisor = 16

// New creates a Map that retains at most capacity entries, evicting the
// lowest-count entry when full. A capacity <= 0 applies the package default.
// Only string keys shard, and only from shardCount upward: a key type the
// map cannot hash would land on one shard, and sharding rounds the
// per-shard capacity up — either would shrink the bound below capacity.
// Everything else runs on a single shard holding the whole budget.
func New[K comparable](capacity int) *Map[K] {
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	m := &Map[K]{}
	sharded := false
	if _, isString := any(*new(K)).(string); isString && capacity >= shardCount {
		seed := maphash.MakeSeed()
		m.hashKey = func(k K) uint64 { return maphash.String(seed, any(k).(string)) } //nolint:forcetypeassert // guarded by isString above
		sharded = true
	}
	perShard := capacity
	if sharded {
		perShard = capacity/shardCount + 1
	}
	for i := range m.shards {
		if sharded || i == 0 {
			m.shards[i].m = make(map[K]*counter, perShard)
			m.shards[i].capacity = perShard
		}
	}
	return m
}

// Inc increments the counter for key by 1, creating the entry if absent.
// When the shard is at capacity, its entry with the lowest count is evicted
// (ties break arbitrarily).  An existing key increments its own atomic —
// no critical section, so a hot key never serialises its concurrent
// increments; counts read during eviction/TopN are advisory (a count can
// lag by in-flight increments at the moment of the read).
func (m *Map[K]) Inc(key K) {
	h := uint64(0)
	if m.hashKey != nil {
		h = m.hashKey(key)
	}
	s := &m.shards[h%shardCount]
	s.mu.RLock()
	e, ok := s.m[key]
	s.mu.RUnlock()
	if ok {
		e.n.Add(1)
		return
	}
	s.mu.Lock()
	if e, ok = s.m[key]; ok {
		s.mu.Unlock()
		e.n.Add(1)
		return
	}
	if s.capacity <= 0 {
		s.mu.Unlock()
		return
	}
	if len(s.m) >= s.capacity {
		m.evictMinLocked(s)
	}
	e = &counter{}
	e.n.Store(1)
	s.m[key] = e
	s.n.Add(1)
	s.mu.Unlock()
}

// evictMinLocked removes, in one pass, a batch of entries sharing the
// shard's lowest count (capacity/evictBatchDivisor, at least one).  One pass
// serves the next batch of newcomers: under a flood of one-off keys — every
// entry at the same count — a full shard spends one O(N) scan per batch
// instead of one per key.  Caller holds s.mu (write).
func (m *Map[K]) evictMinLocked(s *paddedShard[K]) {
	minCount := ^uint64(0)
	for _, e := range s.m {
		minCount = min(minCount, e.n.Load())
	}
	batch := max(s.capacity/evictBatchDivisor, 1)
	for k, e := range s.m {
		if e.n.Load() != minCount {
			continue
		}
		delete(s.m, k)
		s.n.Add(-1)
		batch--
		if batch == 0 {
			return
		}
	}
}

// TopN returns the n entries with the highest counts, ordered by count
// descending. Fewer than n entries are returned when the map holds fewer.
// The result is a fresh slice — callers may keep it.
func (m *Map[K]) TopN(n int) []Entry[K] {
	if m.Len() == 0 {
		return nil
	}
	entries := make([]Entry[K], 0, n)
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.RLock()
		for k, e := range s.m {
			entries = append(entries, Entry[K]{Key: k, Count: e.n.Load()})
		}
		s.mu.RUnlock()
	}
	slices.SortFunc(entries, func(a, b Entry[K]) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		return 0
	})
	if len(entries) > n {
		entries = entries[:n]
	}
	return entries
}

// Len returns the number of tracked entries.
func (m *Map[K]) Len() int {
	n := 0
	for i := range m.shards {
		n += int(m.shards[i].n.Load())
	}
	return n
}

// Clear removes all entries.
func (m *Map[K]) Clear() {
	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		clear(s.m)
		s.n.Store(0)
		s.mu.Unlock()
	}
}

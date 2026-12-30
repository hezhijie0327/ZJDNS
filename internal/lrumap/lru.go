// Package lrumap provides generic, concurrent-safe map data structures with
// bounded capacity and LRU eviction.
//
// LRU ordering is maintained via an embedded doubly-linked list with sentinel
// head/tail nodes: Get and Set (update) move the accessed entry to the front
// (most-recent side); new entries are pushed to the front; eviction removes
// from the back (least-recent side, just before the tail sentinel).
//
// Unlike container/list, the list pointers are embedded directly in each entry,
// eliminating the separate *list.Element heap allocation and the interface
// boxing overhead.
package lrumap

import (
	"sync"
	"sync/atomic"
)

// lruEntry holds a key-value pair with embedded doubly-linked list pointers.
type lruEntry[K comparable, V any] struct {
	key        K
	val        V
	prev, next *lruEntry[K, V]
	// seen is the Map clock value at the entry's last promotion/insert.
	// Read under the read lock on every hit; written only under the write
	// lock.  atomic because the read side holds no exclusive lock.
	seen atomic.Uint64
}

// Map is a concurrent-safe bounded map with LRU eviction.
// The zero value is not usable; use New to create one.
// A Map created via NewSharded dispatches every method to the shard owning
// the key — mu/head/tail are unused in that case.
type Map[K comparable, V any] struct {
	mu sync.RWMutex
	m  map[K]*lruEntry[K, V]
	// read is the lock-free read index (key → *lruEntry), maintained in
	// lockstep with m under mu.  Every Get consults read FIRST: a hot
	// domain's queries all land on one shard, and their RLock/RUnlock pairs
	// were the cache-hit path's largest CPU cost (two atomic RMWs on one
	// cache line per hit) — read.Load runs without touching mu, so hot-key
	// readers never serialise.  The RWMutex path below remains the fallback
	// for keys not yet in read and for every mutation.
	read sync.Map
	head *lruEntry[K, V] // sentinel: most-recent side
	tail *lruEntry[K, V] // sentinel: least-recent side
	len  int
	cap  int

	// clock advances on every insert and promotion.  A hit on an entry
	// whose stamp is older than cap clock ticks (i.e. cap inserts happened
	// since it was last touched — it fell out of the working-set window)
	// upgrades to the write lock and re-promotes; hits inside the window
	// run read-only, so concurrent readers never serialize on list
	// rewrites.  The eviction tail stays genuinely cold.
	clock atomic.Uint64

	// Sharding (NewSharded): non-empty ⇒ every method dispatches to the
	// shard owning the key. Set before the map is published; read-only after.
	// slotShards is a value slice so every shard's mutex sits on its own
	// cache line (see shardSlot) — a pointer slice would let the allocator
	// place consecutive shards' mutexes on one line.
	slotShards []shardSlot[K, V]
	hashKey    func(K) uint64

	// OnEvict, if set, is called with the key and value of an entry that
	// leaves the map: capacity eviction, Delete, Clear, CompareAndDelete.
	// Overwriting a key is not an exit — the key stays — so Set does not
	// fire it.  It runs with the map mutex held, so it must not call back
	// into the map or block.
	OnEvict func(K, V)
}

// New creates a Map with the given capacity. When the map reaches capacity,
// the least recently used entry is evicted to make room for new entries.
func New[K comparable, V any](capacity int) *Map[K, V] {
	if capacity <= 0 {
		capacity = 64
	}
	head := &lruEntry[K, V]{} // sentinel
	tail := &lruEntry[K, V]{} // sentinel
	head.next = tail
	tail.prev = head
	return &Map[K, V]{
		m:    make(map[K]*lruEntry[K, V], capacity),
		head: head,
		tail: tail,
		cap:  capacity,
	}
}

// SetOnEvict configures the eviction callback. The assignment is performed
// under the map mutex so it cannot race a concurrent eviction read.  On a
// sharded map the callback is propagated to every shard.
func (m *Map[K, V]) SetOnEvict(fn func(K, V)) {
	if len(m.slotShards) > 0 {
		for i := range m.slotShards {
			m.slotShards[i].m.SetOnEvict(fn)
		}
		return
	}
	m.mu.Lock()
	m.OnEvict = fn
	m.mu.Unlock()
}

// Get returns the value for key and whether it was found.
//
// Hits run under the READ lock.  Recency is bumped on the hit path only
// when the entry has fallen out of the working-set window (cap inserts
// since its last promotion) — that upgrade takes the write lock; hits on
// entries inside the window never rewrite the list, so concurrent readers
// stop serializing behind every hit's moveToFront.  Eviction quality is
// preserved: the list tail is still the coldest region, and re-accessed
// cold entries are re-promoted exactly.
func (m *Map[K, V]) Get(key K) (V, bool) {
	if len(m.slotShards) > 0 {
		return m.shardFor(key).Get(key)
	}
	if ef, ok := m.read.Load(key); ok {
		e := ef.(*lruEntry[K, V])
		v := e.val
		if m.clock.Load()-e.seen.Load() < uint64(m.cap) { //nolint:gosec // G115: cap is positive (New clamps <= 0 to 64)
			return v, true
		}
		// Fell out of the working-set window — promote under the write
		// lock (identity re-checked there; see the RWMutex path below).
		m.mu.Lock()
		if cur, ok2 := m.m[key]; ok2 && cur == e {
			m.moveToFront(e)
			e.seen.Store(m.clock.Add(1))
		}
		m.mu.Unlock()
		return v, true
	}
	m.mu.RLock()
	e, ok := m.m[key]
	if !ok {
		m.mu.RUnlock()
		var zero V
		return zero, false
	}
	v := e.val
	stale := m.clock.Load()-e.seen.Load() >= uint64(m.cap) //nolint:gosec // G115: cap is positive (New clamps <= 0 to 64)
	m.mu.RUnlock()

	if stale {
		m.mu.Lock()
		// The entry may have been removed between the RUnlock and this
		// Lock (eviction/Delete/Clear) — re-check identity under the
		// write lock, not just pointer detachment: Clear resets the list
		// sentinels without nil-ing every entry's prev/next, so a stale
		// detached-looking entry could otherwise re-link into the fresh
		// list as a ghost (double OnEvict, capacity overshoot).
		if cur, ok := m.m[key]; ok && cur == e {
			m.moveToFront(e)
			e.seen.Store(m.clock.Add(1))
		}
		m.mu.Unlock()
	}
	return v, true
}

// Set stores the value under key, evicting the least recently used entry
// if the map has reached its capacity and key is new.  Overwriting an
// existing key does not invoke OnEvict for the old value: the entry stays
// in the map, and a spill-on-evict cache would otherwise write the
// superseded value to disk once per refresh.
func (m *Map[K, V]) Set(key K, val V) {
	if len(m.slotShards) > 0 {
		m.shardFor(key).Set(key, val)
		return
	}
	m.mu.Lock()
	if e, ok := m.m[key]; ok {
		// Update = replace: the lock-free read index hands out entries
		// without holding mu, so an in-place val write would race a
		// concurrent reader mid-value.  A fresh entry freezes the old one —
		// every reader sees either entry with a stable val.
		m.remove(e)
		ne := &lruEntry[K, V]{key: key, val: val}
		ne.seen.Store(m.clock.Add(1))
		m.m[key] = ne
		m.read.Store(key, ne)
		m.pushFront(ne)
		m.mu.Unlock()
		return
	}
	if m.len >= m.cap {
		m.evictLocked()
	}
	e := &lruEntry[K, V]{key: key, val: val}
	e.seen.Store(m.clock.Add(1))
	m.m[key] = e
	m.read.Store(key, e)
	m.pushFront(e)
	m.len++
	m.mu.Unlock()
}

// LoadOrStore returns the existing value for the key if present.
// Otherwise, it stores and returns the given value.
// The loaded result is true if the key was already present, false if
// the value was freshly stored.
func (m *Map[K, V]) LoadOrStore(key K, val V) (V, bool) {
	if len(m.slotShards) > 0 {
		return m.shardFor(key).LoadOrStore(key, val)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[key]; ok {
		m.moveToFront(e)
		e.seen.Store(m.clock.Add(1))
		return e.val, true
	}
	if m.len >= m.cap {
		m.evictLocked()
	}
	e := &lruEntry[K, V]{key: key, val: val}
	e.seen.Store(m.clock.Add(1))
	m.m[key] = e
	m.read.Store(key, e)
	m.pushFront(e)
	m.len++
	return val, false
}

// Len returns the current number of entries.
func (m *Map[K, V]) Len() int {
	if len(m.slotShards) > 0 {
		n := 0
		for i := range m.slotShards {
			n += m.slotShards[i].m.Len()
		}
		return n
	}
	// m.len only mutates under the write lock — a read lock suffices.
	m.mu.RLock()
	n := m.len
	m.mu.RUnlock()
	return n
}

// Delete removes a key from the map.  OnEvict is invoked for the removed
// entry, mirroring capacity eviction — resource-holding values (dialers,
// clients, sessions) are released on every exit path.
func (m *Map[K, V]) Delete(key K) {
	if len(m.slotShards) > 0 {
		m.shardFor(key).Delete(key)
		return
	}
	m.mu.Lock()
	if e, ok := m.m[key]; ok {
		m.remove(e)
		delete(m.m, key)
		m.read.Delete(key)
		m.len--
		if m.OnEvict != nil {
			m.OnEvict(e.key, e.val)
		}
	}
	m.mu.Unlock()
}

// DeleteNoEvict removes a key without invoking OnEvict — for entries whose
// persisted copy is already gone or known corrupt, where the evict callback
// would re-persist exactly what the delete is discarding.
func (m *Map[K, V]) DeleteNoEvict(key K) {
	if len(m.slotShards) > 0 {
		m.shardFor(key).DeleteNoEvict(key)
		return
	}
	m.mu.Lock()
	if e, ok := m.m[key]; ok {
		m.remove(e)
		delete(m.m, key)
		m.read.Delete(key)
		m.len--
	}
	m.mu.Unlock()
}

// Clear removes all entries from the map.
// OnEvict is called for each evicted entry.
func (m *Map[K, V]) Clear() {
	if len(m.slotShards) > 0 {
		for i := range m.slotShards {
			m.slotShards[i].m.Clear()
		}
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for e := m.head.next; e != m.tail; e = e.next {
		if m.OnEvict != nil {
			m.OnEvict(e.key, e.val)
		}
	}
	m.m = make(map[K]*lruEntry[K, V], m.cap)
	// Drain the read index entry by entry instead of swapping the field:
	// concurrent Gets load the field without the lock, so a field write
	// here is a data race (caught by -race: Get vs Clear).  Holding mu
	// while deleting keeps the swap-free invariant — the field is only
	// ever written at construction.
	for e := m.head.next; e != m.tail; e = e.next {
		m.read.Delete(e.key)
	}
	m.head.next = m.tail
	m.tail.prev = m.head
	m.len = 0
}

// CompareAndSwap replaces the stored value with next only while the entry
// currently holds old (compare by ==) — the record step of a claim protocol
// (LoadOrStore-then-swap is not atomic; two claimants can both observe the
// stale value and both overwrite).  Reports whether the swap happened; a
// missing key is not a swap.  A successful swap counts as a use (LRU touch).
func (m *Map[K, V]) CompareAndSwap(key K, old, next V) bool {
	if len(m.slotShards) > 0 {
		return m.shardFor(key).CompareAndSwap(key, old, next)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[key]; ok && any(e.val) == any(old) {
		e.val = next
		m.moveToFront(e)
		return true
	}
	return false
}

// CompareAndDelete removes the entry for key only if it currently holds val
// (interface equality — V must be a comparable type; slice/map/func values
// would panic here). It reports whether the entry was removed; a concurrent
// Set installing a different value for the same key is preserved.
func (m *Map[K, V]) CompareAndDelete(key K, val V) bool {
	if len(m.slotShards) > 0 {
		return m.shardFor(key).CompareAndDelete(key, val)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.m[key]; ok && any(e.val) == any(val) {
		m.remove(e)
		delete(m.m, key)
		m.read.Delete(key)
		m.len--
		if m.OnEvict != nil {
			m.OnEvict(e.key, e.val)
		}
		return true
	}
	return false
}

// Range calls fn for each entry in the map, from most recent to least recent
// (per shard on a sharded map; cross-shard ordering is not defined).
// Iteration stops if fn returns false — on a sharded map across the
// remaining shards too.  Holds only the read lock: the list pointers mutate
// exclusively under the write lock.
func (m *Map[K, V]) Range(fn func(K, V) bool) {
	if len(m.slotShards) > 0 {
		for i := range m.slotShards {
			if !m.slotShards[i].m.rangeShard(fn) {
				return
			}
		}
		return
	}
	m.rangeShard(fn)
}

// rangeShard walks one shard, most recent first; false = fn asked to stop.
func (m *Map[K, V]) rangeShard(fn func(K, V) bool) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for e := m.head.next; e != m.tail; e = e.next {
		if !fn(e.key, e.val) {
			return false
		}
	}
	return true
}

// moveToFront moves e to the front (most-recent side) of the list.
// Skips the pointer manipulation when e is already at the front.
func (m *Map[K, V]) moveToFront(e *lruEntry[K, V]) {
	if e.prev == m.head {
		return // already at front — skip
	}
	// Unlink from current position.
	e.prev.next = e.next
	e.next.prev = e.prev
	// Insert after head.
	e.prev = m.head
	e.next = m.head.next
	m.head.next.prev = e
	m.head.next = e
}

// pushFront inserts e after the head sentinel.
func (m *Map[K, V]) pushFront(e *lruEntry[K, V]) {
	e.prev = m.head
	e.next = m.head.next
	m.head.next.prev = e
	m.head.next = e
}

// remove unlinks e from the list.
func (m *Map[K, V]) remove(e *lruEntry[K, V]) {
	e.prev.next = e.next
	e.next.prev = e.prev
	e.prev = nil
	e.next = nil
}

// evictLocked removes the least recently used entry (just before the tail sentinel).
// Must be called with m.mu held and m.len >= m.cap > 0.
func (m *Map[K, V]) evictLocked() {
	if e := m.tail.prev; e != m.head {
		m.remove(e)
		delete(m.m, e.key)
		m.read.Delete(e.key)
		m.len--
		if m.OnEvict != nil {
			m.OnEvict(e.key, e.val)
		}
	}
}

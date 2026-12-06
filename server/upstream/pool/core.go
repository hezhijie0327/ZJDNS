// poolCore: the bookkeeping shared by the keyed connection pools (TCP, UDP,
// raw-frame and QUIC).

package pool

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"sync"
	"zjdns/config"
	"zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
)

// MatchKey is a pooled connection's response-routing key — a plain DNS
// message ID (2 bytes) or a DNSCrypt client-nonce prefix (12 bytes) — held
// by value, so deriving it from a datagram never allocates.
type MatchKey struct {
	n byte // significant bytes in b — the two key shapes never collide
	b [maxMatchKeyLen]byte
}

// keyExtractor derives a response's match key from its raw payload.
type keyExtractor func(payload []byte) (MatchKey, bool)

// dialFunc dials the upstream at addr.
type dialFunc func(ctx context.Context, addr string) (net.Conn, error)

// connWrapper turns a freshly dialed socket into the pool's connection type
// and starts its read loop.  It runs with the core mutex held — it must not
// block.
type connWrapper[C pooledConn] func(key string, conn net.Conn, maxPipe int) C

// pooledConn is the lifecycle surface poolCore needs from a pooled
// connection.  Every method is lock-free and non-blocking: the core calls
// them under its own mutex, where blocking would serialise Acquire.
type pooledConn interface {
	comparable
	IsDead() bool
	// IsFull reports a frame-pipelined connection at its in-flight cap
	// (RFC 7766); a stream-multiplexed connection is never full.
	IsFull() bool
	// inFlightCount is the eviction "busy" signal — a connection with
	// exchanges in flight is never evicted.
	inFlightCount() int32
	// lastUsedAt is the LRU eviction key.
	lastUsedAt() int64
	// poolKey is the key the connection is filed under.
	poolKey() string
	close()
}

// dialWatch is the wake-up state for acquires parked behind a key whose every
// dial slot is in flight: ch is closed when a dial of the key finishes, and
// err carries that dial's outcome — written before ch closes.
type dialWatch struct {
	ch  chan struct{}
	err error
}

// poolCore is the bookkeeping shared by the keyed connection pools.  It is
// embedded by value — the concrete pool's fields (mu, conns, total, ...) are
// this struct's — and the pool supplies its pool-specific pieces (what a
// dialed socket wraps into, the log identity) as plain arguments.
//
// Lock discipline: acquire takes mu and returns it released; dialAndAdd and
// admit are entered with mu held and return it released.  Connections are
// closed only AFTER unlocking — close() takes the connection's own mutex, and
// closing under mu would form an ABBA deadlock with Remove.
type poolCore[C pooledConn] struct {
	mu      sync.Mutex
	conns   map[string][]C
	dialing map[string]int
	// watching holds the parked acquires per key; it is created by the first
	// one — most pools never see a parked acquire, and reads through the nil
	// map are free.
	watching map[string]*dialWatch
	maxConns int
	maxPipe  int
	maxTotal int // global cap on live connections across all keys
	total    int // live connections currently tracked in conns
	closed   bool

	// prefix is the canonical log component and error leader; noun names
	// the pooled resource in debug lines ("connection", "socket").
	prefix, noun string
}

// maxMatchKeyLen is the largest key shape: the DNSCrypt client-nonce prefix.
const maxMatchKeyLen = dnscryptcrypto.NonceSize / 2

// IDKey routes plain DNS responses by their 2-byte message ID.
func IDKey(id uint16) MatchKey {
	var k MatchKey
	k.n = 2
	binary.BigEndian.PutUint16(k.b[:2], id)
	return k
}

// BytesKey routes responses by prefix — a plain DNS ID (2 bytes) or a DNSCrypt
// client-nonce prefix (maxMatchKeyLen bytes); longer prefixes are cut to
// maxMatchKeyLen.
func BytesKey(prefix []byte) MatchKey {
	var k MatchKey
	for _, b := range prefix[:min(len(prefix), maxMatchKeyLen)] {
		k.b[k.n] = b
		k.n++
	}
	return k
}

// PlainKey is the keyExtractor for plain DNS: the response echoes the query
// ID in its first two bytes.
func PlainKey(payload []byte) (MatchKey, bool) {
	if len(payload) < 2 {
		return MatchKey{}, false
	}
	return IDKey(uint16(payload[0])<<8 | uint16(payload[1])), true
}

// newPoolCore builds a core with the given limits; <= 0 applies the config
// default for that limit.
func newPoolCore[C pooledConn](maxConns, maxPipe, maxTotal int, prefix, noun string) poolCore[C] {
	if maxConns <= 0 {
		maxConns = config.DefaultMaxConns
	}
	if maxPipe <= 0 {
		maxPipe = config.DefaultMaxPipe
	}
	if maxTotal <= 0 {
		maxTotal = config.DefaultMaxPoolTotalConns
	}
	return poolCore[C]{
		conns:    make(map[string][]C),
		dialing:  make(map[string]int),
		maxConns: maxConns,
		maxPipe:  maxPipe,
		maxTotal: maxTotal,
		prefix:   prefix,
		noun:     noun,
	}
}

// acquire returns a live, non-full connection for key — dialing a new one
// when the key has room — or the least-loaded live connection when every
// slot is taken.  A key with every dial slot in flight and nothing reusable
// parks the caller until a dial finishes (waitForDial) — a cold-start burst
// must not fail the queries past the dial budget.  ErrNoAvailableSocket
// means the caller's context ended while parked.
func (p *poolCore[C]) acquire(ctx context.Context, key, dialAddr string, dial dialFunc, wrap connWrapper[C]) (C, error) {
	for {
		p.mu.Lock()
		// A shut-down pool answers before dialing — a query must not pay a dial
		// (and its timeout) only to be discarded afterwards.
		if p.closed {
			p.mu.Unlock()
			var zero C
			return zero, ErrPoolShutdown
		}
		live := p.conns[key]
		// A lone live connection needs no dead filter — the state of nearly every
		// acquire, so the prune call is skipped for it.
		if len(live) != 1 || live[0].IsDead() {
			live = p.prune(key)
		}

		// When no connections exist yet, skip the scan entirely.
		if len(live) == 0 {
			if p.dialing[key] < p.maxConns {
				return p.dialAndAdd(ctx, key, dialAddr, dial, wrap)
			}
			if err := p.waitForDial(ctx, key); err != nil {
				var zero C
				return zero, err
			}
			continue
		}

		// First live connection with room wins; a full one is only remembered as
		// the fallback for when the key cannot grow.
		var leastLoaded C
		haveLeast := false // a type-parameter value cannot be compared to nil
		leastCount := math.MaxInt
		for _, c := range live {
			if !c.IsFull() {
				p.mu.Unlock()
				// TOCTOU: readLoop may close c after Unlock.  Benign — Exchange
				// detects it via closed.Load() and the caller retries.
				return c, nil
			}
			if inFlight := int(c.inFlightCount()); inFlight < leastCount {
				leastCount, leastLoaded, haveLeast = inFlight, c, true
			}
		}

		if len(live)+p.dialing[key] < p.maxConns {
			c, err := p.dialAndAdd(ctx, key, dialAddr, dial, wrap)
			if err != nil && haveLeast && !leastLoaded.IsDead() {
				return leastLoaded, nil
			}
			return c, err
		}

		p.mu.Unlock()
		if haveLeast {
			return leastLoaded, nil
		}
		var zero C
		return zero, fmt.Errorf("%s: no available %s to %s", p.prefix, p.noun, key)
	}
}

// waitForDial parks an acquire whose key has every dial slot in flight and
// nothing reusable.  Entered with p.mu held, returns it released; a nil
// return tells the caller to look at the key again.  A failed dial fails the
// parked query with it once no sibling dial is left — re-dialing in turn
// would serialise the waiters behind one dead upstream.
func (p *poolCore[C]) waitForDial(ctx context.Context, key string) error {
	for {
		w := p.watching[key]
		if w == nil {
			w = &dialWatch{ch: make(chan struct{})}
			if p.watching == nil {
				p.watching = make(map[string]*dialWatch)
			}
			p.watching[key] = w
		}
		p.mu.Unlock()

		select {
		case <-w.ch:
		case <-ctx.Done():
			return ErrNoAvailableSocket
		}

		p.mu.Lock()
		// A successful dial filed its connection under the still-held mutex,
		// and a shut-down pool is answered by the next acquire pass.
		if w.err == nil || p.closed || len(p.conns[key]) > 0 {
			p.mu.Unlock()
			return nil
		}
		if p.dialing[key] == 0 {
			p.mu.Unlock()
			return fmt.Errorf("%s: dial %s: %w", p.prefix, key, w.err)
		}
		// A sibling dial is still in flight — its outcome decides too.
	}
}

// releaseWaiters wakes every acquire parked on key's in-flight dials with
// their outcome.  Must be called with p.mu held, and the mutex must stay
// held until the dial's effect on the key is visible (admit has filed the
// connection) — a woken waiter re-checks only after re-taking it.
func (p *poolCore[C]) releaseWaiters(key string, err error) {
	w := p.watching[key]
	if w == nil {
		return
	}
	w.err = err
	close(w.ch)
	delete(p.watching, key)
}

// dialAndAdd dials a new connection and adds it to the pool.  It is entered
// with p.mu held and returns it released.
func (p *poolCore[C]) dialAndAdd(ctx context.Context, key, dialAddr string, dial dialFunc, wrap connWrapper[C]) (C, error) {
	p.dialing[key]++
	p.mu.Unlock()

	conn, dialErr := dial(ctx, dialAddr)

	p.mu.Lock()
	p.decDialing(key)
	if dialErr != nil {
		p.releaseWaiters(key, dialErr)
		p.mu.Unlock()
		var zero C
		return zero, fmt.Errorf("%s: dial %s: %w", p.prefix, key, dialErr)
	}
	p.releaseWaiters(key, nil) // the mutex stays held until admit has filed the connection
	return p.admit(key, wrap(key, conn, p.maxPipe))
}

// admit files a freshly created connection under key — replacing a dead one
// when the key is at its cap — and evicts for the global cap.  It is entered
// with p.mu held and returns it released.  A connection arriving at a shut
// down pool or at a key holding only live connections is closed after the
// unlock, with ErrPoolShutdown or ErrMaxConnsReached.
func (p *poolCore[C]) admit(key string, c C) (C, error) {
	var zero C
	// Pool was shut down while the connection was being created — discard it.
	if p.closed {
		p.mu.Unlock()
		c.close()
		return zero, ErrPoolShutdown
	}

	if len(p.conns[key]) >= p.maxConns {
		dead, replaced := p.replaceDead(key)
		if !replaced {
			p.mu.Unlock()
			c.close()
			if log.IsDebug() {
				log.Debugf("%s: pool for %s already at limit (%d), discarding extra %s", p.prefix, key, p.maxConns, p.noun)
			}
			return zero, ErrMaxConnsReached
		}
		p.conns[key] = append(p.conns[key], c)
		p.total++ // replaceDead decremented for the dead one — net-zero swap
		n := len(p.conns[key])
		p.mu.Unlock()
		dead.close()
		if log.IsDebug() {
			log.Debugf("%s: dialed new %s to %s (pool=%d/%d)", p.prefix, p.noun, key, n, p.maxConns)
		}
		return c, nil
	}

	p.conns[key] = append(p.conns[key], c)
	p.total++
	// Global cap: a flood of distinct upstream keys (recursive TCP fallbacks,
	// forced-TCP configs, authoritative NS addresses) must not grow the
	// connection working set without bound.
	evicted := p.evictForCap(c)
	n := len(p.conns[key]) // captured under the lock — the logs below run unlocked
	total := p.total
	p.mu.Unlock()
	for _, v := range evicted {
		v.close()
		if log.IsDebug() {
			log.Debugf("%s: evicted %s %s for capacity (total=%d/%d)", p.prefix, p.noun, v.poolKey(), total, p.maxTotal)
		}
	}
	if log.IsDebug() {
		log.Debugf("%s: dialed new %s to %s (pool=%d/%d, total=%d/%d)", p.prefix, p.noun, key, n, p.maxConns, total, p.maxTotal)
	}
	return c, nil
}

// decDialing decrements the in-flight dialing count and removes the key from
// the dialing map when it reaches zero.  Must be called with p.mu held.
func (p *poolCore[C]) decDialing(key string) {
	p.dialing[key]--
	if p.dialing[key] == 0 {
		delete(p.dialing, key)
	}
}

// evictForCap evicts around the newcomer skip down to the global cap and
// returns the live victims — the caller closes them outside p.mu.  Must be
// called with p.mu held.
func (p *poolCore[C]) evictForCap(skip C) []C {
	var evicted []C
	for p.total > p.maxTotal {
		victim, live, removed := p.evictOne(skip)
		if !removed {
			break // nothing evictable — the newcomer stays
		}
		if live {
			evicted = append(evicted, victim)
		}
	}
	return evicted
}

// evictOne removes one connection to make room — dead first, then the
// idle-oldest; in-flight connections are never evicted (killing one fails
// its waiters and triggers dial/evict churn).  removed is false when nothing
// is evictable — every connection is busy — and the pool transiently
// overshoots maxTotal; idle connections self-close via the read-loop idle
// timeout and ReapDead reclaims their slots.  A live victim is returned NOT
// closed: the caller closes it outside p.mu (ABBA convention).  Must be
// called with p.mu held; skip is never evicted.
func (p *poolCore[C]) evictOne(skip C) (victim C, live, removed bool) {
	var zero C
	// (1) Dead connections cost a slot while waiting for the reap — drop
	// them without closing anything (their readLoop already closed).
	for key, conns := range p.conns {
		for i, c := range conns {
			if c.IsDead() {
				takeAt(p.conns, key, i)
				p.total--
				return zero, false, true
			}
		}
	}
	// (2) Least-recently-used idle connection — an in-flight eviction costs
	// its waiters a failed query; an idle one costs nothing.
	victimKey, victimIdx := "", 0
	haveVictim := false
	oldest := int64(math.MaxInt64)
	for key, conns := range p.conns {
		for i, c := range conns {
			if c == skip || c.IsDead() || c.inFlightCount() > 0 {
				continue
			}
			if last := c.lastUsedAt(); last < oldest {
				oldest, victim, victimKey, victimIdx, haveVictim = last, c, key, i, true
			}
		}
	}
	if !haveVictim {
		return zero, false, false // only busy connections left — soft-cap overshoot
	}
	takeAt(p.conns, victimKey, victimIdx)
	p.total--
	return victim, true, true
}

// prune drops key's dead connections and returns the live remainder, which
// stays filed under key — unless nothing is left and the key is deleted.
// The filter is in place: it never allocates.  Must be called with p.mu held.
func (p *poolCore[C]) prune(key string) []C {
	conns := p.conns[key]
	live := conns[:0]
	for _, c := range conns {
		if !c.IsDead() {
			live = append(live, c)
		}
	}
	if len(live) == len(conns) {
		return live
	}
	p.total -= len(conns) - len(live) // dead-filter accounting
	storeLive(p.conns, key, live)
	return live
}

// replaceDead removes and returns a dead connection filed under key;
// found is false when none is dead.  Must be called with p.mu held; the
// caller closes the returned connection outside p.mu.
func (p *poolCore[C]) replaceDead(key string) (dead C, found bool) {
	for i, c := range p.conns[key] {
		if c.IsDead() {
			takeAt(p.conns, key, i)
			p.total--
			return c, true
		}
	}
	var zero C
	return zero, false
}

// ReapDead drops dead connections from every pool key and deletes keys with
// no live connections left.  Called periodically by the server — a connection
// idle-recycled by its readLoop otherwise stays pinned under its address key
// (counting against the global cap) until that address is queried again, and
// the key space itself grows with every distinct upstream address ever seen.
func (p *poolCore[C]) ReapDead() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key := range p.conns {
		p.prune(key)
	}
}

// Remove closes and removes a pooled connection.
func (p *poolCore[C]) Remove(target C) {
	p.mu.Lock()
	key := target.poolKey()
	for i, c := range p.conns[key] {
		if c != target {
			continue
		}
		takeAt(p.conns, key, i)
		p.total--
		p.mu.Unlock()
		target.close()
		return
	}
	p.mu.Unlock()
}

// Shutdown closes all pooled connections and clears the pool.  It is safe to
// call multiple times.
func (p *poolCore[C]) Shutdown() {
	p.mu.Lock()
	p.closed = true
	all := make([]C, 0, p.total)
	for _, conns := range p.conns {
		all = append(all, conns...)
	}
	p.conns = make(map[string][]C)
	p.total = 0
	for key := range p.watching {
		p.releaseWaiters(key, nil) // the next acquire pass of a woken caller answers ErrPoolShutdown
	}
	p.mu.Unlock()

	for _, c := range all {
		c.close()
	}
}

// takeAt removes and returns the connection at index i of the key's set,
// deleting the key when its set becomes empty.
func takeAt[C pooledConn](conns map[string][]C, key string, i int) C {
	c := conns[key][i]
	conns[key] = append(conns[key][:i], conns[key][i+1:]...)
	storeLive(conns, key, conns[key])
	return c
}

// storeLive installs a key's connection slice after a dead filter — an
// all-dead key is deleted outright so stale keys do not pin map entries
// until ReapDead.
func storeLive[C pooledConn](conns map[string][]C, key string, live []C) {
	if len(live) == 0 {
		delete(conns, key)
		return
	}
	conns[key] = live
}

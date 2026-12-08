package pool

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"zjdns/internal/doq"
	"zjdns/internal/log"

	"github.com/quic-go/quic-go"
)

// quicDialFunc dials a QUIC connection to the upstream at addr.
type quicDialFunc func(ctx context.Context, addr string) (*quic.Conn, error)

// QUICConn wraps a QUIC connection with lifecycle tracking.
type QUICConn struct {
	Conn      *quic.Conn
	addr      string
	lastUsed  atomic.Int64 // log.NowUnix() of the last acquire — LRU eviction key
	closed    atomic.Bool
	closeOnce sync.Once
}

// QUIC manages a set of QUIC connections per upstream server key.
type QUIC struct {
	poolCore[*QUICConn]
}

// NewQUIC creates a QUIC with the specified maximum connections.  maxTotal
// caps the live connection count across all keys; <= 0 applies the config
// default.
func NewQUIC(maxConns, maxTotal int) *QUIC {
	return &QUIC{poolCore: newPoolCore[*QUICConn](maxConns, 0, maxTotal, "UPSTREAM", "QUIC connection")}
}

func (c *QUICConn) close() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = c.Conn.CloseWithError(doq.QUICCodeNoError, "pool connection closed")
	})
}

// IsDead reports a connection closed by the pool or terminated by the peer.
func (c *QUICConn) IsDead() bool {
	if c.closed.Load() {
		return true
	}
	// Also check the underlying quic-go connection context, which closes when
	// the remote peer terminates the connection or an unrecoverable transport
	// error occurs.
	select {
	case <-c.Conn.Context().Done():
		c.closed.Store(true)
		return true
	default:
		return false
	}
}

// IsFull is always false: a QUIC connection carries queries as streams, not
// as pipeline slots, so it never runs out of room.
func (c *QUICConn) IsFull() bool { return false }

// inFlightCount is always 0 — the pool tracks no per-connection in-flight
// count, so eviction never treats a QUIC connection as busy: it multiplexes
// over streams, and evicting a busy one costs its queries a re-dial, bounded
// by 0-RTT resumption.
func (c *QUICConn) inFlightCount() int32 { return 0 }

func (c *QUICConn) lastUsedAt() int64 { return c.lastUsed.Load() }

func (c *QUICConn) poolKey() string { return c.addr }

// Acquire gets a reusable QUIC connection for the key — round-robin across
// the pooled ones, dialing a new one when none is pooled.  A key with every
// dial slot in flight parks the caller until a dial finishes (same contract
// as poolCore.acquire); ErrNoAvailableSocket means the caller's context
// ended while parked.
func (p *QUIC) Acquire(ctx context.Context, key string, dial quicDialFunc) (*QUICConn, error) {
	// Check for context cancellation before acquiring the lock to avoid
	// a potentially blocking lock acquisition on a cancelled context.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolShutdown
		}
		live := p.prune(key)
		if len(live) > 0 {
			// Round-robin across live connections rather than always returning
			// live[0], which would leave connections[1..N] unused.
			idx := rand.IntN(len(live)) //nolint:gosec // G404: QUIC connection selection — not cryptographic
			pc := live[idx]
			pc.lastUsed.Store(log.NowUnix())
			p.mu.Unlock()
			return pc, nil
		}
		if p.dialing[key] >= p.maxConns {
			if err := p.waitForDial(ctx, key); err != nil {
				return nil, err
			}
			continue
		}
		break
	}
	p.dialing[key]++
	p.mu.Unlock()

	conn, err := dial(ctx, key)

	p.mu.Lock()
	p.decDialing(key)
	if err != nil {
		p.releaseWaiters(key, err)
		p.mu.Unlock()
		return nil, fmt.Errorf("%s: dial %s: %w", p.prefix, key, err)
	}
	pc := &QUICConn{Conn: conn, addr: key}
	pc.lastUsed.Store(log.NowUnix())
	p.releaseWaiters(key, nil) // the mutex stays held until admit has filed the connection
	return p.admit(key, pc)
}

// Put returns a QUIC connection to the pool for reuse.  A connection the
// pool already holds, a dead one, or one arriving at a full key or a shut
// down pool is closed instead of pooled.
func (p *QUIC) Put(key string, conn *quic.Conn) {
	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()
		_ = conn.CloseWithError(doq.QUICCodeNoError, "pool closed")
		return
	}

	// Dedup: if this connection is already in the pool, drop it.
	for _, existing := range p.conns[key] {
		if existing.Conn == conn {
			p.mu.Unlock()
			return
		}
	}

	// Reject dead connections: a concurrently-closed conn (e.g. after a
	// Remove by another query sharing the same *quic.Conn) would consume a
	// pool slot until the next Acquire filters it out.
	if conn.Context().Err() != nil {
		p.mu.Unlock()
		_ = conn.CloseWithError(doq.QUICCodeNoError, "connection already closed")
		return
	}

	if len(p.conns[key]) >= p.maxConns {
		p.mu.Unlock()
		_ = conn.CloseWithError(doq.QUICCodeNoError, "pool full")
		return
	}
	pc := &QUICConn{Conn: conn, addr: key}
	pc.lastUsed.Store(log.NowUnix())
	p.conns[key] = append(p.conns[key], pc)
	p.total++
	// Put-inserted connections are subject to the same global-cap eviction
	// as the Acquire dial path, and lastUsed is set so fresh connections do
	// not evict first.
	evicted := p.evictForCap(pc)
	total := p.total // capture under the lock — the log below runs after Unlock
	p.releaseWaiters(key, nil)
	p.mu.Unlock()
	for _, v := range evicted {
		v.close()
		if log.IsDebug() {
			log.Debugf("%s: evicted %s %s for capacity after Put (total=%d/%d)", p.prefix, p.noun, v.addr, total, p.maxTotal)
		}
	}
}

// WarmUp dials a new QUIC connection and adds it to the pool without returning
// it.  This pre-establishes the QUIC handshake so the first real query avoids
// the dial latency.  A saturated or shut-down pool is a no-op (same semantics
// as ConnPool.WarmUp — warm-up must not surface as a startup error).
func (p *QUIC) WarmUp(ctx context.Context, key string, dial quicDialFunc) error {
	_, err := p.Acquire(ctx, key, dial)
	if errors.Is(err, ErrNoAvailableSocket) || errors.Is(err, ErrMaxConnsReached) || errors.Is(err, ErrPoolShutdown) {
		return nil
	}
	return err
}

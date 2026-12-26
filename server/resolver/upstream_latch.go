// Per-server consecutive-failure latch (forwarding upstreams — a recursive
// walk's failure is per-name evidence the failure cache already softens, so
// handleRecursiveQuery records no strikes): a dead upstream must not
// cost every query a goroutine and a socket dial held to the full query
// timeout.  After DefaultUpstreamFailureThreshold consecutive failures the
// server enters a bounded cooldown and the fan-out skips it when at least
// one healthy primary remains; a server that answers clears the count, and
// the cooldown expiry retries it — healing without a restart.

package resolver

import (
	"sync"
	"sync/atomic"
	"zjdns/config"
	"zjdns/internal/log"
)

// upstreamLatchState is one server's consecutive-failure record.
type upstreamLatchState struct {
	strikes     int
	cooledUntil int64 // log.NowUnix() seconds — zero when not cooling
}

// upstreamLatch tracks consecutive query failures per upstream (keyed by
// protocol|address|proxy: a dead UDP server must not cool its TCP sibling,
// and a dead proxy must not cool the server reached through another route).
// nil-safe on every method — test resolvers without a latch keep today's
// dial-everything behavior.
type upstreamLatch struct {
	mu    sync.Mutex
	state map[string]*upstreamLatchState
	// entries counts the strike records in state — the lock-free fast path
	// of cooling(): a fleet with no failures (the steady state) reads zero
	// and skips the mutex.  The fan-out calls cooling() once per server
	// before every launch, so under multi-core miss load the shared mutex
	// was the first contention point of the forward path.  Record/Success
	// maintain it under mu; a concurrent cooling() that races a first
	// failure may take the locked path unnecessarily (harmless) — the
	// reverse (missing a cooldown for one launch) heals on the next query.
	entries atomic.Int32
}

func newUpstreamLatch() *upstreamLatch {
	return &upstreamLatch{state: make(map[string]*upstreamLatchState)}
}

// latchKey identifies the upstream a strike belongs to: protocol, address
// and proxy — a dead SOCKS5 proxy must not latch the same server reached
// through another route (or directly).
func latchKey(server *config.UpstreamServer) string {
	return server.Protocol + "|" + server.Address + "|" + server.Proxy
}

// recordFailure counts one failed exchange; reaching the threshold arms the
// cooldown (one Warn — a server crossing into cooldown is an operator event,
// the per-strike detail stays out of the log).  A failure after an expired
// cooldown re-arms it at once: the expiry probe was the retry, and while the
// strike count stays above the threshold the server costs one dial per
// cooldown window, not one per query.
func (l *upstreamLatch) recordFailure(server *config.UpstreamServer) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	key := latchKey(server)
	s := l.state[key]
	if s == nil {
		s = &upstreamLatchState{}
		l.state[key] = s
		l.entries.Add(1)
	}
	s.strikes++
	if s.strikes >= config.DefaultUpstreamFailureThreshold && s.cooledUntil <= log.NowUnix() {
		s.cooledUntil = log.NowUnix() + int64(config.DefaultUpstreamFailureCooldown.Seconds())
		log.Warnf("UPSTREAM: %s entered failure cooldown after %d consecutive failures — skipping while a healthy primary remains (retry after %s)", server.Address, s.strikes, config.DefaultUpstreamFailureCooldown)
	}
}

// recordSuccess clears the count after an answered exchange so an
// intermittently failing server starts every latch from zero.
func (l *upstreamLatch) recordSuccess(server *config.UpstreamServer) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	key := latchKey(server)
	if _, ok := l.state[key]; ok {
		delete(l.state, key)
		l.entries.Add(-1)
	}
}

// cooling reports whether the server is inside its failure cooldown.
func (l *upstreamLatch) cooling(server *config.UpstreamServer) bool {
	if l == nil {
		return false
	}
	if l.entries.Load() == 0 {
		return false // no strike records — nothing can be cooling
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.state[latchKey(server)]
	return s != nil && s.cooledUntil > log.NowUnix()
}

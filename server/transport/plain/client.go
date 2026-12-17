// Package plain implements outbound DNS queries over plain UDP and TCP.
package plain

import (
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/internal/lrumap"
	"zjdns/server/defense"
	"zjdns/server/proxy"
	"zjdns/server/transport/pool"
)

// Client executes DNS queries over plain UDP and TCP transports.
type Client struct {
	tcpPool  *pool.ConnPool
	udpPool  *pool.UDPPool
	getProxy func(*config.UpstreamServer) proxy.Dialer
	timeout  time.Duration
	hopGuard *defense.HopGuard // shared LRU cache for TTL fingerprints

	// hopguardWarned dedups the capture-unavailable notice per address.
	// Bounded LRU, not sync.Map: in recursive mode the keys are every
	// authority address the walk ever touches, and proxy + hopguard (the
	// degraded pairing that triggers the notice) grows that set without
	// limit.
	hopguardWarned *lrumap.Map[string, struct{}]

	// tcpReuse classifies each pool key's TCP connection reuse (RFC 7766
	// §6.1.1 leaves the policy to the server): reuseOK takes the pooled
	// path, anything else a fresh connection per query.  Bounded LRU for
	// the same reason as hopguardWarned.
	tcpReuse *lrumap.Map[string, *atomic.Int32]

	// tcpReuseStrikes counts consecutive pooled-exchange failures per pool
	// key; reaching config.DefaultTCPReuseDowngradeAfter downgrades the
	// key's reuseOK classification back to reuseUnknown (fresh connection +
	// re-probe).  Bounded alongside tcpReuse.
	tcpReuseStrikes *lrumap.Map[string, *atomic.Int32]
}

// New creates a Client for plain UDP and TCP DNS queries.
// All parameters must be non-nil; the returned Client dereferences them
// unconditionally in ExecuteUDP/ExecuteTCP.
func New(tcpPool *pool.ConnPool, getProxy func(*config.UpstreamServer) proxy.Dialer, timeout time.Duration) *Client {
	c := &Client{
		tcpPool:  tcpPool,
		udpPool:  pool.NewUDPPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns, pool.PlainKey),
		getProxy: getProxy,
		timeout:  timeout,
		hopGuard: defense.NewHopGuard(),
	}
	c.hopguardWarned = lrumap.New[string, struct{}](config.DefaultHopGuardWarnedMapCapacity)
	c.tcpReuse = lrumap.New[string, *atomic.Int32](config.DefaultTCPReuseStateCacheSize)
	c.tcpReuseStrikes = lrumap.New[string, *atomic.Int32](config.DefaultTCPReuseStateCacheSize)
	return c
}

// HopGuard exposes the shared TTL-fingerprint cache for defense-uncertainty
// decisions at the ExecuteQuery level (armed baseline = positive UDP
// verification; learning phase = uncertain).
func (c *Client) HopGuard() *defense.HopGuard {
	if c == nil {
		return nil
	}
	return c.hopGuard
}

// Close shuts down the TCP and UDP pools, stopping all readLoop goroutines.
func (c *Client) Close() {
	if c != nil && c.tcpPool != nil {
		c.tcpPool.Shutdown()
	}
	if c != nil && c.udpPool != nil {
		c.udpPool.Shutdown()
	}
}

// ReapDead drops dead sockets/connections from the UDP and TCP pools — an
// idle-recycled readLoop socket otherwise stays pinned under its address key
// (counting against the global cap) until that address is queried again.
// Called periodically by the server.
func (c *Client) ReapDead() {
	if c != nil && c.udpPool != nil {
		c.udpPool.ReapDead()
	}
	if c != nil && c.tcpPool != nil {
		c.tcpPool.ReapDead()
	}
}

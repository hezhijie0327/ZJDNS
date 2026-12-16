// Package hostresolve caches hostname→IP resolution for upstream dials.
//
// Hostname upstreams resolve once per hostname per TTL
// (singleflight-deduplicated) instead of on every pool dial and per-query
// fallback; DialContext and ResolveUDPAddr wrap LookupHost for the two dial
// shapes the upstream clients use.
//
// SNI safety contract: a cached dial IP must never change TLS ServerName
// semantics.  Transports that derive SNI from the dial address (quic-go's
// DoQ/DoH3 when ServerName is empty, pion's DTLS/DTLCP fallback) MUST set
// ServerName explicitly from the original hostname before dialing a cached
// IP; DoT/DoH/TLCP take ServerName from config or the URL and are
// unaffected.
package hostresolve

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"
)

// Cache resolves hostnames with a TTL'd LRU and singleflight dedup.
type Cache struct {
	entries *lrumap.Map[string, entry] // lazy expiry on Get (dnscrypt state pattern)
	// pinned holds the static name→IP bindings stamped upstreams carry
	// (draft-denis-dns-stamps §4.3.2): the stamp address is the server's
	// own, and resolving the name through the system resolver would
	// reintroduce the bootstrap dependency the stamp removes.
	pinMu  sync.RWMutex
	pinned map[string][]net.IP // guarded by pinMu; key: lower-cased host
	group  *pending.ResultGroup[string, []net.IP]
	lookup func(ctx context.Context, host string) ([]net.IP, error) // net.DefaultResolver.LookupIP in New; swappable in tests
}

// entry is one cached resolution.  ips is shared — callers must not mutate
// the returned slice.
type entry struct {
	ips     []net.IP
	expires int64 // log.NowUnix() seconds
}

// streamDialer is the dial shape both *net.Dialer and *socks5.Dialer satisfy.
type streamDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

const (
	defaultCapacity = 128
	defaultTTL      = 60 // seconds — upstream hostnames are stable; re-resolution is cheap
	lookupTimeout   = 2 * time.Second
)

// Default is the process-wide resolution cache shared by all upstream
// dial paths.
var Default = New()

// New creates a resolution cache with the system resolver.
func New() *Cache {
	return &Cache{
		entries: lrumap.New[string, entry](defaultCapacity),
		group:   pending.NewResultGroup[string, []net.IP](),
		lookup: func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		},
	}
}

// Pin binds host to ips permanently: every later lookup of the name returns
// the pinned addresses, in order, without consulting the resolver.  The name
// is matched case-insensitively — URL hosts reach the cache as written.
//
// Stamps that share a provider name share one binding: a later Pin adds the
// addresses the binding lacks (first-pinned order kept) instead of replacing
// it, so no stamped upstream silently loses its own address to another
// stamp's — two stamps for one name are one address pool, served by one
// certificate.  An empty list pins nothing.
func (c *Cache) Pin(host string, ips []net.IP) {
	if len(ips) == 0 {
		return
	}
	c.pinMu.Lock()
	defer c.pinMu.Unlock()
	if c.pinned == nil {
		c.pinned = make(map[string][]net.IP)
	}
	key := strings.ToLower(host)
	// A fresh slice every time: a lookup in flight holds the previous one.
	merged := make([]net.IP, 0, len(c.pinned[key])+len(ips))
	merged = append(merged, c.pinned[key]...)
	for _, ip := range ips {
		if !slices.ContainsFunc(merged, ip.Equal) {
			merged = append(merged, ip)
		}
	}
	c.pinned[key] = merged
}

// pinnedIPs returns the static binding for host, or nil when the name is
// not pinned.  The slice is shared — callers must not mutate it.
func (c *Cache) pinnedIPs(host string) []net.IP {
	c.pinMu.RLock()
	defer c.pinMu.RUnlock()
	return c.pinned[strings.ToLower(host)]
}

// LookupHost returns the cached IPs for host, resolving and caching on a
// miss.  Concurrent misses for the same host share one resolution; errors
// and empty answers are not cached (the next query retries).  The returned
// slice is owned by the cache — callers must not mutate it.
func (c *Cache) LookupHost(ctx context.Context, host string) ([]net.IP, error) {
	if ips := c.pinnedIPs(host); ips != nil {
		return ips, nil
	}
	if e, ok := c.entries.Get(host); ok && log.NowUnix() < e.expires {
		return e.ips, nil
	}
	ips, err, _ := c.group.Do(ctx, host, func(workCtx context.Context) ([]net.IP, error) {
		if e, ok := c.entries.Get(host); ok && log.NowUnix() < e.expires {
			return e.ips, nil // re-check under the flight (dnscrypt state() discipline)
		}
		// Detach from the leader's query context so a first-wins cancel does
		// not fail the whole flight; bounded by lookupTimeout.
		lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(workCtx), lookupTimeout)
		defer cancel()
		ips, err := c.lookup(lookupCtx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			// An empty success must not be pinned for the TTL: every dial in
			// that window would fail even after the name resolves again.
			return nil, fmt.Errorf("no addresses for host %s", host)
		}
		c.entries.Set(host, entry{ips: ips, expires: log.NowUnix() + defaultTTL})
		return ips, nil
	})
	return ips, err
}

// DialContext resolves any hostname in addr through the cache and dials
// each resolved address in turn until one connects, mirroring net.Dialer's
// sequential fallback (multi-A hosts keep full coverage).  IP-literal
// addrs bypass the cache.
func (c *Cache) DialContext(ctx context.Context, network, addr string, d streamDialer) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	ips, err := c.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var firstErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr // ips is never empty here (LookupHost rejects empty answers)
}

// ResolveUDPAddr resolves addr (host:port) through the cache to a
// *net.UDPAddr, taking the first address — mirroring net.ResolveUDPAddr's
// single-address semantics.  IP literals bypass the cache.
func (c *Cache) ResolveUDPAddr(ctx context.Context, addr string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := net.LookupPort("udp", port)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: p}, nil
	}
	ips, err := c.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	return &net.UDPAddr{IP: ips[0], Port: p}, nil
}

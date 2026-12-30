package resolver

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/probe"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ── Latency-sorted NS address cache ──────────────────────────────────────────
//
// Root servers and per-nameserver addresses are stored as regular TypeA/TypeAAAA
// cache entries by the resolution flow (or cacheRootHint for root servers).
// probe.ProbeNSAddrs runs background latency probes and stores results in
// ip_latency; sortAnswerByLatency in cache.Get() reorders records at read time.
// The pattern mirrors regular A/AAAA queries: write entry → probe → sort.

// addrsFromRRs extracts "ip:port" strings from A/AAAA records.
func addrsFromRRs(records []dns.RR) []string {
	addrs := make([]string, 0, len(records))
	for _, r := range records {
		if addr := rrToAddr(r); addr != "" {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

// rrToAddr extracts the "ip:port" string from an A or AAAA record.
func rrToAddr(r dns.RR) string {
	switch r := r.(type) {
	case *dns.A:
		return net.JoinHostPort(r.A.String(), config.DefaultUDPPort)
	case *dns.AAAA:
		return net.JoinHostPort(r.AAAA.String(), config.DefaultUDPPort)
	}
	return ""
}

// cacheRootHint writes one root server's addresses as TypeA/TypeAAAA entries.
func cacheRootHint(s cache.Store, name string, addrs []string) {
	typeGroups := make(map[uint16][]dns.RR)
	for _, addr := range addrs {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			rr := new(dns.A)
			rr.Hdr = dns.Header{Name: name, Class: dns.ClassINET, TTL: uint32(config.DefaultRootCacheTTL)}
			rr.Addr = netip.AddrFrom4([4]byte(ip4))
			typeGroups[dns.TypeA] = append(typeGroups[dns.TypeA], rr)
		} else {
			addrObj, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			rr := new(dns.AAAA)
			rr.Hdr = dns.Header{Name: name, Class: dns.ClassINET, TTL: uint32(config.DefaultRootCacheTTL)}
			rr.Addr = addrObj
			typeGroups[dns.TypeAAAA] = append(typeGroups[dns.TypeAAAA], rr)
		}
	}
	for qtype, records := range typeGroups {
		s.Set(name, qtype, dns.ClassINET, nil, records, nil, nil, false, 0)
	}
}

// lookupRootServers returns root server addresses ordered by probe latency.
// Each root name is looked up via the normal NS cache path; on cold start
// the name is bootstrapped from rootHints inline. Once cached, root servers
// behave identically to any other NS.
func (r *Recursive) lookupRootServers() []string {
	if r == nil || r.cache == nil {
		return allRootAddrs()
	}

	// Root addresses change at most monthly, but the uncached path runs 26
	// spill-tier lookups (13 names × A/AAAA). Serve the memoized set within the
	// root cache TTL; the refresh path below re-probes on expiry.
	now := log.NowUnix()
	r.rootCacheMu.Lock()
	if r.rootCache != nil && now-r.rootCacheTime < int64(config.DefaultRootCacheTTL) {
		cached := r.rootCache
		r.rootCacheMu.Unlock()
		return cached
	}
	// Cold or expired: install a PROVISIONAL set right now so concurrent
	// walks return immediately — memoizing only AFTER the 26 spill-tier
	// lookups below would let every walk race the still-cold cache and
	// re-run the full read path (lookupNSAddrsFromCache →
	// GetTypes/LatencyLastProbe per root name), piling thousands of
	// goroutines onto the exhausted spill tier and wedging the process
	// (observed: 2,469 LatencyLastProbe + 946 GetTypes waiters mid-batch).
	// Serving the raw hints (or the previous set on expiry) is safe — the
	// fill below atomically replaces it with the latency-sorted version.
	provisional := r.rootCache
	if provisional == nil {
		provisional = allRootAddrs()
	}
	r.rootCache = provisional
	r.rootCacheTime = now
	r.rootCacheMu.Unlock()

	hints := loadHints()
	all := make([]string, 0, len(hints)*2) // ~2 addrs per root server
	failedNames := 0
	for name, addrs := range hints {
		cached := r.lookupNSAddrsFromCache(name, func() { cacheRootHint(r.cache, name, addrs) })
		if len(cached) == 0 {
			// Cold start for this name: write + probe + read back.
			cacheRootHint(r.cache, name, addrs)
			if probe.TryProbeNSAddrs(r.cache, addrs) {
				go func() { defer zdnsutil.HandlePanic("NS addr probe"); probe.ProbeNSAddrs(r.ctx, r.cache, addrs) }()
			}
			cached = r.lookupNSAddrsFromCache(name, nil)
		}
		if len(cached) == 0 {
			failedNames++
		}
		all = append(all, cached...)
	}
	if len(all) == 0 {
		return allRootAddrs()
	}
	// A transient failure of one root name (unparseable hint or a failed
	// cache read) must not permanently shrink the root set: merge the
	// remaining hints' raw addresses.  The check counts failed NAMES, not
	// addresses — the full set holds ~26 addresses for 13 names, so an
	// address-count comparison would only trip after seven names failed
	// and the shrunk set would stay memoized for the whole root-cache TTL.
	if failedNames > 0 {
		seen := make(map[string]bool, len(all))
		for _, a := range all {
			seen[a] = true
		}
		for _, addrs := range hints {
			for _, a := range addrs {
				if !seen[a] {
					all = append(all, a)
					seen[a] = true
				}
			}
		}
	}
	// Global latency sort across families and names: per-entry sorting put
	// every IPv6 record after every IPv4 record regardless of measured
	// latency, so the fastest servers were never actually queried first.
	sorted := r.sortAddrsByLatency(all)

	// Memoize for DefaultRootCacheTTL: concurrent queries race to fill
	// the cache; the loser's work is discarded, both serve the winner's set.
	r.rootCacheMu.Lock()
	r.rootCache = sorted
	r.rootCacheTime = now
	r.rootCacheMu.Unlock()
	return sorted
}

// sortAddrsByLatency orders addresses by their cached probe latency (fastest
// first), with unprobed addresses last. Latency is best-effort: any lookup
// failure leaves the order unchanged.
func (r *Recursive) sortAddrsByLatency(addrs []string) []string {
	if len(addrs) <= 1 || r.cache == nil {
		return addrs
	}
	// Pre-resolve hosts once — SplitHostPort inside the comparator would run
	// O(n log n) times. Sort an index slice so the pre-resolved hosts stay
	// positionally aligned with addrs.
	hosts := make([]string, len(addrs))
	lat := make(map[string]int, len(addrs))
	probed := make(map[string]bool, len(addrs))
	for i, a := range addrs {
		host, _, err := net.SplitHostPort(a)
		if err != nil {
			host = a
		}
		hosts[i] = host
		if ms, ok := r.cache.Latency(host); ok {
			lat[host] = ms
			probed[host] = true
		}
	}
	idx := make([]int, len(addrs))
	for i := range idx {
		idx[i] = i
	}
	slices.SortStableFunc(idx, func(i, j int) int {
		la, aOK := lat[hosts[i]]
		lb, bOK := lat[hosts[j]]
		switch {
		case aOK != bOK:
			if aOK {
				return -1 // probed first
			}
			return 1
		case aOK && la != lb:
			if la < lb {
				return -1
			}
			return 1
		}
		return 0
	})
	sorted := make([]string, len(addrs))
	for i, j := range idx {
		sorted[i] = addrs[j]
	}
	return sorted
}

// allRootAddrs returns every address from rootHints as a flat slice.
func allRootAddrs() []string {
	var all []string
	for _, addrs := range loadHints() {
		all = append(all, addrs...)
	}
	return all
}

// lookupNSAddrsFromCache looks up latency-sorted NS addresses via per-type
// TypeA/TypeAAAA entries. Triggers background refresh when the cached entry
// is expired or within the prefetch window (matching regular A/AAAA).
//
// Only addresses of a family this host can reach are returned: a name whose
// cache holds the other family alone reads as a miss, so the caller resolves
// the usable family instead of treating the name as addressed and then losing
// every address at the query-time family filter.
//
// If refreshEntry is non-nil, it is called before the latency probe to
// refresh the cache entries themselves (e.g. root hints re-write).
func (r *Recursive) lookupNSAddrsFromCache(nsName string, refreshEntry func()) []string {
	if r == nil || r.cache == nil {
		return nil
	}

	// Memoized strings first: a fresh hit skips the GetTypes wire copy +
	// Unpack + per-record String/JoinHostPort entirely (the RR.String()
	// allocation hotspot under recursive load).  nil-guarded — bare test
	// harnesses construct Recursive without the map.
	if r.nsAddrFmt != nil {
		key := zdnsutil.Canonical(dnsutil.Fqdn(nsName))
		if e, ok := r.nsAddrFmt.Get(key); ok && log.NowUnix()-e.ts < int64(config.DefaultNSAddrFmtTTL.Seconds()) {
			return e.addrs
		}
	}

	// One query fetches both the A and AAAA entries (NS address lookups
	// never carry ECS).
	entries, found, expired := r.cache.GetTypes(nsName, dns.ClassINET, [2]uint16{dns.TypeA, dns.TypeAAAA})
	// GetTypes hands out pool-owned TTL-offset slices and response wires —
	// return them exactly once on every exit path (the recursive hot path
	// would otherwise permanently drain both pools).
	defer func() {
		for _, e := range entries {
			if e == nil {
				continue
			}
			e.ReleaseOffsets()
			pool.ReleaseWire(e.ResponseWire)
			cache.ReleaseTTLOffsets(e.NoDNSSECOffsets)
			pool.ReleaseWire(e.NoDNSSECWire)
			cache.ReleaseEntry(e)
		}
	}()
	addrs := make([]string, 0, 4)
	needsRefresh := false
	for i, entry := range entries {
		if !found[i] || entry == nil {
			continue
		}
		_ = entry.Unpack() // _ = error: an unpack failure leaves Answer nil — treated as a miss
		if len(entry.Answer) == 0 {
			continue
		}
		if expired[i] && !entry.CanServeExpired(config.DefaultStaleMaxAge) {
			continue
		}
		for _, r := range entry.Answer {
			if addr := rrToAddr(r); addr != "" {
				addrs = append(addrs, addr)
			}
		}
		needsRefresh = needsRefresh || expired[i] || entry.ShouldPrefetch(config.DefaultPrefetchThresholdPercent)
	}

	if needsRefresh && len(addrs) > 0 {
		if refreshEntry != nil {
			refreshEntry()
		}
		if probe.TryProbeNSAddrs(r.cache, addrs) {
			go func() { defer zdnsutil.HandlePanic("NS addr probe"); probe.ProbeNSAddrs(r.ctx, r.cache, addrs) }()
		}
	}

	// Filtered before the memo so a single-family host pays the per-address
	// parse once per memo TTL, not per lookup.
	addrs = filterByFamily(addrs, r.addressFamily)

	if r.nsAddrFmt != nil && len(addrs) > 0 {
		r.nsAddrFmt.Set(zdnsutil.Canonical(dnsutil.Fqdn(nsName)), &nsAddrFmtEntry{ts: log.NowUnix(), addrs: addrs})
	}

	return addrs
}

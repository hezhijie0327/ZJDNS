// Hedged upstream launch: rank the forwarding fan-out by learned per-IP
// latency and hold primaries beyond the first wave for a bounded delay, so
// a historically slow (or dead) first choice does not drag every miss while
// cutting outbound query amplification.  The recursive walk already races
// latency-ranked authorities first and widens on a timer — this mirrors
// that cadence for the forwarding path.

package resolver

import (
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
	"zjdns/config"
)

// upstreamHost extracts the dial host from an upstream address for latency
// lookups: "ip:port" via SplitHostPort, a URL (DoH/DoH3) via its Hostname,
// otherwise the raw address.  Returns "" when no IP literal can be derived —
// hostname upstreams stay unranked (unknown latency) rather than paying a
// resolution round trip here.
func upstreamHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	} else if u, uerr := url.Parse(addr); uerr == nil && u.Hostname() != "" {
		addr = u.Hostname()
	}
	addr = strings.Trim(addr, "[]")
	if net.ParseIP(addr) == nil {
		return ""
	}
	return addr
}

// planHedge computes the per-worker launch delay for one queryUpstream
// fan-out, aligned with the rotated launch order (index i ↔
// servers[(startIdx+i)%len(servers)]).  Primaries beyond
// config.DefaultUpstreamHedgeFirstWave — latency-ranked, probed upstreams
// first, rotation as the tie-break among unprobed ones — hold
// config.DefaultUpstreamHedgeDelay before querying.  Fallback upstreams are
// never held: they are the safety net and their adoption gate already bounds
// them.  A resolver without a cache (or a fan-out within the wave budget)
// returns all-zero delays — the fire-everything behavior.
func (r *Resolver) planHedge(servers []*config.UpstreamServer, startIdx int) []time.Duration {
	n := len(servers)
	primaries := 0
	for _, s := range servers {
		if !s.Fallback {
			primaries++
		}
	}
	delays := make([]time.Duration, n)
	if primaries <= config.DefaultUpstreamHedgeFirstWave || r.cache == nil {
		return delays
	}

	type hedgeEntry struct {
		idx    int
		latMS  int
		probed bool
	}
	entries := make([]hedgeEntry, n)
	for i := range entries {
		s := servers[(startIdx+i)%n]
		latMS, ok := 0, false
		if host := upstreamHost(s.Address); host != "" {
			latMS, ok = r.cache.Latency(host)
		}
		entries[i] = hedgeEntry{idx: i, latMS: latMS, probed: ok}
	}
	slices.SortStableFunc(entries, func(a, b hedgeEntry) int {
		switch {
		case a.probed != b.probed:
			if a.probed {
				return -1
			}
			return 1
		case a.probed && a.latMS != b.latMS:
			if a.latMS < b.latMS {
				return -1
			}
			return 1
		}
		return 0
	})

	wave := 0
	for _, e := range entries {
		if servers[(startIdx+e.idx)%n].Fallback {
			continue
		}
		if wave >= config.DefaultUpstreamHedgeFirstWave {
			delays[e.idx] = config.DefaultUpstreamHedgeDelay
		}
		wave++
	}
	return delays
}

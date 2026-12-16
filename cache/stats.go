package cache

import (
	"context"
	"fmt"
	"net"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/stats"
	"zjdns/internal/ttl"
)

// RecordRequest updates the in-memory query statistics (atomic counters) and,
// for non-hit results, the per-RCODE top-N domain journal. Pure memory — no
// allocation beyond the journal map — so it never blocks or fails the
// query hot path. Stats are not persisted: counters reset on restart. The
// caller must pass a canonical qname (dnsutil.Canonical) in r.Qname.
func (s *Cache) RecordRequest(r *stats.RequestRecord) {
	if r == nil || s.statsMgr == nil {
		return
	}
	s.statsMgr.Record(r)
}

// FlushDB resets a single store and reports how many items it dropped:
// "stats" (the in-memory counters — the count is the recorded queries they
// summed to), "querylog" (the in-memory per-RCODE journal), "cache" (the
// memory-tier entries; the disk tier is cleared with them), "latency" (the
// in-memory latency entries).  "delegation" and "zone" are not owned by the
// cache store — a no-op reporting zero.
func (s *Cache) FlushDB(target string) (int64, error) {
	switch target {
	case "stats":
		if s.statsMgr != nil {
			return s.statsMgr.ResetCounters(), nil
		}
	case "querylog":
		if s.statsMgr != nil {
			return s.statsMgr.ResetJournal(), nil
		}
	case "cache":
		dropped := int64(s.entries.Len())
		// Detach the evict callback for the wipe: Clear() would enqueue a
		// spill write per entry only for the file to be truncated right
		// after.
		s.entries.SetOnEvict(nil)
		s.entries.Clear()
		if s.spill != nil {
			// Drain the async writer BEFORE clearing: writes enqueued
			// before the detach must land before the Clear, not resurrect
			// wiped entries after it.  Bounded — a stalled disk must not
			// hang the admin endpoint.  Drain (unlike Close) keeps the
			// writer registered — the unified mode's shared writer must
			// stay usable, and the legacy writer is reused as-is.
			if s.spillW != nil {
				drainCtx, cancel := context.WithTimeout(context.Background(), config.DefaultBackgroundTimeout)
				s.spillW.Drain(drainCtx)
				cancel()
			}
			if err := s.spill.Clear(); err != nil {
				log.Warnf("CACHE: spill clear failed: %v", err)
			}
			s.entries.SetOnEvict(func(key cacheKey, ce *cacheEntry) {
				if ce.ts > 0 && ttl.CanServeExpired(ce.ts, ce.ttl, config.DefaultStaleMaxAge) {
					s.spillW.Enqueue(key.encode(), ce.ts, ce.ttl, ce.validated, ce.msgWire)
				}
			})
		}
		return dropped, nil
	case "latency":
		dropped := int64(s.latencies.Len())
		// Clear in place (lrumap is internally locked) — replacing the map
		// pointer unsynchronized would race the cache-hit hot path and the
		// latency-probe goroutines.  Evict callback detached for the
		// wipe, same reason as the cache tier.
		s.latencies.SetOnEvict(nil)
		s.latencies.Clear()
		s.hasLatencyData.Store(false)
		if s.spillLat != nil {
			// Drain before clearing — same resurrect window as the cache
			// tier above; Drain keeps the writer registered (see there).
			if s.spillLatW != nil {
				drainCtx, cancel := context.WithTimeout(context.Background(), config.DefaultBackgroundTimeout)
				s.spillLatW.Drain(drainCtx)
				cancel()
			}
			if err := s.spillLat.Clear(); err != nil {
				log.Warnf("CACHE: latency spill clear failed: %v", err)
			}
			s.latencies.SetOnEvict(func(key string, e latEntry) {
				if e.lastProbe > 0 {
					s.spillLatW.Enqueue(key, e.lastProbe, 0, false, marshalLatency(e))
				}
			})
		}
		return dropped, nil
	case "delegation", "zone":
		// Not owned by the cache store — no-op.
	default:
		return 0, fmt.Errorf("unknown flush target %q", target)
	}
	return 0, nil
}

// Clear resets the whole store: entries and latency data, plus the
// in-memory stats counters and per-RCODE journal.
func (s *Cache) Clear() (int64, error) {
	n1, err := s.FlushDB("cache")
	if err != nil {
		return 0, err
	}
	n2, err := s.FlushDB("stats")
	if err != nil {
		return n1, err
	}
	n3, err := s.FlushDB("querylog")
	if err != nil {
		return n1 + n2, err
	}
	n4, err := s.FlushDB("delegation")
	if err != nil {
		return n1 + n2 + n3, err
	}
	n5, err := s.FlushDB("latency")
	if err != nil {
		return n1 + n2 + n3 + n4, err
	}
	return n1 + n2 + n3 + n4 + n5, nil
}

// Stats returns aggregated cache statistics as formatted TXT records.
//
// Reads the in-memory stats.Journal snapshot.  O(1) counters plus a
// per-RCODE top-N sort, so Stats() is cheap regardless of query volume.
func (s *Cache) Stats() []string {
	if s.statsMgr == nil {
		return nil
	}
	return s.statsMgr.FormatLines(int64(s.entries.Len()))
}

// StatsRcode returns the per-RCODE top-N domain journal lines — the
// highest-count domain names per RCODE.  Served by the zjdns.stats.rcode
// CHAOS query, separate from the aggregated Stats() output.
func (s *Cache) StatsRcode() []string {
	if s.statsMgr == nil {
		return nil
	}
	return s.statsMgr.FormatRcodeLines()
}

// UpdateLatency stores a latency measurement keyed by IP only. All domains
// sharing the same IP reuse the same entry — latency is measured once, not
// once per domain.  New measurements are smoothed via integer EWMA
// (srtt = (srtt + rtt) / N) to suppress single-sample jitter; the first
// probe for an IP or an expired entry is stored directly.
func (s *Cache) UpdateLatency(ip string, latencyMS int) {
	if latencyMS < 0 {
		latencyMS = 0
	}
	if net.ParseIP(ip) == nil {
		// Set the flag only after validation — a non-IP arg must not enable
		// the per-hit latency sort (an empty table can never reorder
		// anything).
		return
	}
	s.UpdateLatencyBatch(map[string]int{ip: latencyMS})
}

// UpdateLatencyBatch stores a batch of latency measurements and bumps the
// latency generation ONCE when any smoothed value changed — a probe round
// touching N IPs must not invalidate every per-entry sorted-wire cache N
// times.  Entries whose IPs kept their smoothed value (stable RTTs) keep
// serving their cached sort across probe rounds.
func (s *Cache) UpdateLatencyBatch(values map[string]int) {
	if len(values) == 0 {
		return
	}

	now := log.NowUnix()
	changed := false
	validSeen := false
	for ip, latencyMS := range values {
		if latencyMS < 0 {
			latencyMS = 0
		}
		if net.ParseIP(ip) == nil {
			// Set the flag only after validation — a non-IP key must not
			// enable the per-hit latency sort (an empty table can never
			// reorder anything).
			continue
		}
		oldLatency, hadOld := -1, false
		if old, ok := s.latencies.Get(ip); ok {
			if old.lastProbe > 0 && old.lastProbe >= now-defaultStaleMaxAge {
				// Unbiased integer EWMA: srtt = ((N-1)·srtt + rtt) / N.  The
				// naive (srtt + rtt) / N form converges to rtt/(N-1) for
				// N > 2 — a systematic underestimate — so N must weight the
				// previous value.
				latencyMS = ((config.DefaultLatencyProbeSmoothFactor-1)*old.latency + latencyMS) / config.DefaultLatencyProbeSmoothFactor
			}
			oldLatency, hadOld = old.latency, true
		}
		s.latencies.Set(ip, latEntry{latency: latencyMS, lastProbe: now})
		validSeen = true
		if !hadOld || materialLatencyChange(oldLatency, latencyMS) {
			changed = true
		}
	}
	// Arm the sort gate only once a valid IP actually landed in the table —
	// an all-invalid batch (mis-keyed caller) must not enable the per-hit
	// latency sort.
	if validSeen {
		s.hasLatencyData.Store(true)
	}
	if changed {
		// Bump the latency generation: per-entry sorted-wire caches built
		// under an older generation are stale and rebuild on their next hit.
		s.latencyGen.Add(1)
	}
}

// materialLatencyChange reports whether an EWMA update is large enough to
// plausibly reorder answers.  Probes constantly perturb smoothed latencies
// by tiny amounts; bumping the generation on every tick made the per-entry
// sorted-wire version fast path nearly unhittable — every multi-answer
// A/AAAA hit re-paid Unpack+sort+repack for a sort that could not change
// the order.  A material change is one exceeding 1/8 of the previous value
// (plus a 1ms floor): one EWMA tick with α=1/2 moves the value by at most
// half an RTT delta, so sustained RTT shifts cross the threshold promptly
// while noise cannot accumulate into a bump.
func materialLatencyChange(old, newMS int) bool {
	threshold := old/8 + 1
	return newMS > old+threshold || newMS < old-threshold
}

// LatencyLastProbe returns the last probe time for an IP. Returns (0, false)
// if the IP has never been probed or its entry is older than the stale
// window (lazy expiry on read).
// A memory miss is retried against the latency spill tier (promoting on hit).
func (s *Cache) LatencyLastProbe(ip string) (int64, bool) {
	e, ok := s.latencies.Get(ip)
	if !ok && s.spillLat != nil {
		if lat, spillOK := s.getLatencyFromSpill(ip); spillOK {
			e, ok = lat, true
		}
	}
	if !ok {
		return 0, false
	}
	// Note: lastProbe==0 is ambiguous (never probed vs. fresh entry) — both
	// trigger a probe, which is harmless for fresh entries.
	if e.lastProbe == 0 || e.lastProbe < log.NowUnix()-defaultStaleMaxAge {
		return 0, false
	}
	return e.lastProbe, true
}

// Latency returns the smoothed probe latency for an IP in milliseconds.
// A memory miss is retried against the latency spill tier (promoting on
// hit); entries past the stale window read as a miss (lazy expiry).
func (s *Cache) Latency(ip string) (int, bool) {
	e, ok := s.latencies.Get(ip)
	if !ok && s.spillLat != nil {
		if lat, spillOK := s.getLatencyFromSpill(ip); spillOK {
			e, ok = lat, true
		}
	}
	if !ok {
		return 0, false
	}
	if e.lastProbe == 0 || e.lastProbe < log.NowUnix()-defaultStaleMaxAge {
		return 0, false
	}
	return e.latency, true
}

// PruneQueryJournal is a no-op: the query journal is pure memory (per-RCODE
// top-N counters, bounded by topk capacity) and never grows beyond its bound,
// so there is nothing to prune.  Kept to satisfy StoreLifecycle and its
// existing callers.
func (s *Cache) PruneQueryJournal(retentionSec int64) (int64, error) {
	return 0, nil
}

package handler

import (
	"context"
	"sync/atomic"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/ttl"
	"zjdns/server/resolver"
	"zjdns/server/resolver/dnssec"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// metaStore is the optional cache.Store extension carrying response
// metadata into the entry (RFC 7871 §7.3.1 authoritative ECS scope, RFC
// 9824 §5.1 compact-restored mark).  Defined here — the consumer package —
// per the consumer-side interface convention; the plain Set path remains
// the fallback for stores that do not implement it.
type metaStore interface {
	SetWithMeta(qname string, qtype, qclass uint16, ecs *edns.ECSOption,
		answer, authority, additional []dns.RR, validated bool, rcode uint16, meta cache.EntryMeta)
}

// Secondary resolves an additional QTYPE for an in-flight query: cache
// first (fresh entries only — stale secondary data would be served with its
// full stored TTL and no stale-answer EDE), then singleflight resolution
// through the shared pending group.  This is the single implementation of
// the lookup pattern the MQTYPE QTx merge and the DNS64 A-lookup share.
type Secondary struct {
	store    cache.Store
	resolver Resolver
	pending  *PendingRequests
}

// NewSecondary creates a Secondary lookup from the shared chain
// collaborators (nil store/pending skip those stages).
// ecsEchoMismatchCount samples the background-path ECS-echo-mismatch Warn
// (the miss path has its own counter in middleware) — atomic, hot path.
var ecsEchoMismatchCount atomic.Uint64

func NewSecondary(store cache.Store, res Resolver, pending *PendingRequests) *Secondary {
	return &Secondary{store: store, resolver: res, pending: pending}
}

// Lookup returns the resolution result for qname/qtype, preferring a fresh
// cache entry.  Cached NODATA answers are returned as-is (empty Answer) —
// the caller decides what an empty answer means for its transform.
func (s *Secondary) Lookup(ctx context.Context, qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, dnssecOK bool) *resolver.QueryResult {
	if s.store != nil {
		if entry, found, isExpired := s.store.Get(qname, qtype, qclass, ecsOpt); found {
			ok := !isExpired && entry.Unpack() == nil
			// Read everything the wire carries BEFORE releasing it: the
			// release is a sync.Pool.Put, and another goroutine can
			// AcquireWire and overwrite the buffer between the Put and
			// these reads.
			rcode, authoritative := entry.WireRcode(), entry.WireAuthoritative()
			// The pooled TTL-offset slice and the pooled response wire are
			// released on every path — the unpacked RR sections reference
			// neither.
			entry.ReleaseOffsets()
			pool.ReleaseWire(entry.ResponseWire)
			if ok {
				// Serve the REMAINING TTL: the stored wire carries original
				// TTLs and this path skips the offset-table decay the serve
				// path applies.  Cacheable stays false — the data is already
				// cached, and re-storing it would reset the entry's TTL
				// lease without an upstream revalidation.
				elapsed := ttl.Elapsed(entry.Timestamp)
				return &resolver.QueryResult{
					Answer:     zdnsutil.ProcessRecords(entry.Answer, elapsed, true, true),
					Authority:  zdnsutil.ProcessRecords(entry.Authority, elapsed, true, true),
					Additional: zdnsutil.ProcessRecords(entry.Additional, elapsed, true, true),
					Validated:  entry.Validated, Rcode: rcode, Authoritative: authoritative,
					// The RFC 5155 §9.2 mark rides along: DNS64 and the CNAME
					// aggregation fold the AD-ineligibility from here.
					DNSSECADSuppressed: entry.ADSuppressed,
					Cacheable:          false,
				}
			}
		}
	}
	query := func() *resolver.QueryResult {
		return s.resolver.Query(ctx, Question{Name: qname, Qtype: qtype, Qclass: qclass}, ecsOpt)
	}
	if s.pending != nil {
		return s.pending.DoJoin(qname, qtype, qclass, ecsOpt, dnssecOK, query)
	}
	return query()
}

// StoreIfCacheable writes a resolution result to the cache under the single
// cacheability gate: bogus DNSSEC results are never cached (an enforce
// instance sharing the DB must not serve them from cache), truncated results
// are never cached (a TC answer carries partial RRsets — caching it
// self-poisons for the entry TTL), and validated RRsets get the RFC 4035
// §5.3.3 TTL cap.  Returns true when the entry was written.  This is the only
// path that populates the response cache from a QueryResult — the miss path,
// background refreshes and MQTYPE additional types all funnel through it.
//
// The RFC 7871 §7.2.1 echo verification lives HERE, not only on the miss
// path: background writers (prefetch, stale refresh, MQTYPE merge, TC drain)
// carry no QueryContext, so a §7.2.1 check above this gate would exempt them
// from the poison gate the miss path enforces.  ecsOpt is the same option the
// caller passed to resolver.Query — OutboundECS re-derives the §7.1.1-clamped
// copy the response's echo must match.
func StoreIfCacheable(store cache.Store, qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, qr *resolver.QueryResult) bool {
	// Belt-and-suspenders beside qr.Cacheable: a response carrying a
	// ZJDNS no-cache EDE (fallback provenance, defense uncertainty) is
	// refused even if a producer forgot to clear Cacheable.
	if !qr.Cacheable || qr.Truncated || edns.IsZJDNSNoCacheEDE(qr.UpstreamEDE) || !resolver.DNSSECCacheable(qr.Validated, qr.DNSSECEDE) {
		return false
	}
	// RFC 2308 §3: cacheable negative answers are NXDOMAIN and NODATA
	// (NOERROR + SOA) only — a SERVFAIL/REFUSED verdict is transient
	// upstream state, and the negative-TTL cache would pin it for the SOA
	// TTL (the dedicated short-TTL failure cache owns failure tracking).
	if qr.Rcode != dns.RcodeSuccess && qr.Rcode != dns.RcodeNameError {
		return false
	}
	if !edns.VerifyECSResponse(edns.OutboundECS(ecsOpt), qr.ECS) {
		// Security-relevant event (spoofed or misrouted response) — sampled
		// Warn: an upstream that consistently rewrites ECS (or a spoofer)
		// hits this branch at full query rate and would flood the log.
		if n := ecsEchoMismatchCount.Add(1); n%config.DefaultECSMismatchWarnEvery == 1 {
			log.Warnf("EDNS: ECS echo mismatch for %s — refusing cache write (spoofed or misrouted, RFC 7871 §7.2.1) [%dth]", qname, n)
		}
		return false
	}
	// RFC 4035 §5.3.3: cap TTL of authenticated RRsets.
	if qr.Validated {
		dnssec.CapValidatedTTL(qr.Answer, qr.Authority, qr.Additional)
	}
	// qr.ECS is the upstream response's ECS echo — its ScopePrefix is the
	// authoritative's scope (RFC 7871 §7.3.1); a nil ECS means the
	// authoritative was silent (implicitly general within the queried
	// prefix).  CompactRestored marks an NXDOMAIN restored from a compact
	// answer's NXNAME signal (RFC 9824 §5.1).
	var meta cache.EntryMeta
	if qr.ECS != nil {
		meta.Scope = qr.ECS.ScopePrefix
	}
	meta.CompactRestored = qr.CompactRestored
	meta.ADSuppressed = qr.DNSSECADSuppressed
	if mw, ok := store.(metaStore); ok {
		mw.SetWithMeta(qname, qtype, qclass, ecsOpt, qr.Answer, qr.Authority, qr.Additional, qr.Validated, qr.Rcode, meta)
	} else {
		store.Set(qname, qtype, qclass, ecsOpt, qr.Answer, qr.Authority, qr.Additional, qr.Validated, qr.Rcode)
	}
	// RFC 8198: a validated denial's signature-verified NSEC/NSEC3 records
	// feed the aggressive-negative index (memory-only, no spill).  DenialProof
	// comes only from cryptographic validation — recursive and (since the
	// forward crypto gate) forward paths alike; the old AD-heuristic
	// forwarding path that never qualified is gone.
	if qr.DenialProof != nil {
		store.IndexNegative(qname, qclass, qr.DenialProof, qr.Authority)
	}
	// RFC 8198 §5.3: a validated positive answer's wildcard expansions
	// (RFC 4035 §5.3.4, owner labels > RRSIG Labels) feed the wildcard cache
	// — only from fresh cryptographic validation (qr.CryptoValidated, recursive
	// or forward chain-of-trust), never from provenance-free cache hops or
	// ECS-scoped answers (the wildcard index is not keyed by client subnet).
	if qr.CryptoValidated && len(qr.Answer) > 0 && ecsOpt == nil && (qr.ECS == nil || qr.ECS.ScopePrefix == 0) {
		store.IndexWildcard(qname, qclass, qr.Answer, qr.Authority)
	}
	return true
}

// The single cache-write funnel for QueryResult producers: cacheability
// gates, the RFC 7871 §7.3 echo MUST, and the §7.3.1 scope plumbing.

package resolver

import (
	"sync/atomic"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
)

// metaStore is the response cache's entry-metadata write capability
// (cache.Cache implements it; test doubles may not).
type metaStore interface {
	SetWithMeta(qname string, qtype, qclass uint16, ecs *config.ECSOption,
		answer, authority, additional []dns.RR, validated bool, rcode uint16, meta cache.EntryMeta)
}

// ecsEchoMismatchCount samples the background-path ECS-echo-mismatch Warn
// (the miss path has its own counter in middleware) — atomic, hot path.
var ecsEchoMismatchCount atomic.Uint64

// StoreIfCacheable writes a resolution result to the cache under the single
// cacheability gate: bogus DNSSEC results are never cached (an enforce
// instance sharing the DB must not serve them from cache), truncated results
// are never cached (a TC answer carries partial RRsets — caching it
// self-poisons for the entry TTL), and validated RRsets get the RFC 4035
// §5.3.3 TTL cap.  Returns true when the entry was written.  This is the only
// path that populates the response cache from a QueryResult — the miss path,
// background refreshes, MQTYPE additional types and the fallback background
// fill all funnel through it.
//
// The RFC 7871 §7.3 echo verification lives HERE, not only on the miss
// path: background writers (prefetch, stale refresh, MQTYPE merge, TC drain,
// fallback fill) carry no QueryContext, so a §7.3 check above this gate
// would exempt them from the poison gate the miss path enforces.  ecs is the
// same option the caller passed to resolver.Query — OutboundECS re-derives
// the §7.1.1-clamped copy the response's echo must match.
func StoreIfCacheable(store cache.Store, qname string, qtype, qclass uint16, ecs *edns.ECSOption, qr *QueryResult) bool {
	// Belt-and-suspenders beside qr.Cacheable: a response carrying a
	// ZJDNS no-cache EDE (fallback provenance, defense uncertainty) is
	// refused even if a producer forgot to clear Cacheable, and a walk
	// that observed a poisoned response never populates the cache — the
	// TCP restart after it serves the clean answer, but the observation
	// means the name is contested.
	if !qr.Cacheable || qr.Truncated || qr.Poisoned || edns.IsZJDNSNoCacheEDE(qr.UpstreamEDE) || !DNSSECCacheable(qr.Validated, qr.DNSSECEDE) {
		return false
	}
	// RFC 2308 §3: cacheable negative answers are NXDOMAIN and NODATA
	// (NOERROR + SOA) only — a SERVFAIL/REFUSED verdict is transient
	// upstream state, and the negative-TTL cache would pin it for the SOA
	// TTL (the dedicated short-TTL failure cache owns failure tracking).
	if qr.Rcode != dns.RcodeSuccess && qr.Rcode != dns.RcodeNameError {
		return false
	}
	if !edns.VerifyECSResponse(edns.OutboundECS(ecs), qr.ECS) {
		// Security-relevant event (spoofed or misrouted response) — sampled
		// Warn: an upstream that consistently rewrites ECS (or a spoofer)
		// hits this branch at full query rate and would flood the log.
		if n := ecsEchoMismatchCount.Add(1); n%config.DefaultECSMismatchWarnEvery == 1 {
			log.Warnf("EDNS: ECS echo mismatch for %s — refusing cache write (spoofed or misrouted, RFC 7871 §7.3) [%dth]", qname, n)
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
		mw.SetWithMeta(qname, qtype, qclass, ecs, qr.Answer, qr.Authority, qr.Additional, qr.Validated, qr.Rcode, meta)
	} else {
		store.Set(qname, qtype, qclass, ecs, qr.Answer, qr.Authority, qr.Additional, qr.Validated, qr.Rcode)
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
	// or forward chain-of-trust), never from provenance-free cache hops, and
	// only GENERAL answers: the index is not keyed by client subnet.  General
	// is an authoritative SCOPE of 0 (RFC 7871 §7.2.1: suitable for all
	// addresses in the family) or no ECS on either side; an authoritative
	// that stayed silent behind an ECS-bearing query is scoped to the queried
	// prefix (§7.3.1) and stays out.  With ECS on by default every public
	// client's query carries an option, so keying this on "no client ECS"
	// left the index empty under the default configuration.
	general := qr.ECS != nil && qr.ECS.ScopePrefix == 0 || qr.ECS == nil && edns.OutboundECS(ecs) == nil
	if qr.CryptoValidated && len(qr.Answer) > 0 && general {
		store.IndexWildcard(qname, qclass, qr.Answer, qr.Authority)
	}
	return true
}

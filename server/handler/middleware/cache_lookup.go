package middleware

import (
	"context"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
)

// CacheLookup checks the response cache before the resolver runs.
// Three outcomes:
//   - Fresh hit: builds the response and short-circuits.
//   - Expired but can serve stale: serves stale, refresh strategy delegated
//     to the refreshCoordinator.
//   - Miss or expired-and-cannot-serve: delegates to next.
type CacheLookup struct {
	store       cache.Store
	refresh     *refreshCoordinator
	preferStale bool
	// aggressiveNSEC enables RFC 8198 synthesis of NXDOMAIN/NODATA from the
	// cached, signature-verified NSEC/NSEC3 index on a cache miss.
	aggressiveNSEC bool
	// dns64 disables that synthesis for AAAA queries when DNS64 is wired:
	// a synthesized AAAA-NODATA would bypass the DNS64 middleware's A-based
	// synthesis (RFC 6147 §5.1.2).
	dns64 bool
	// trustedRootKeyTag reports whether a key tag belongs to an active root
	// KSK the resolver trusts — the RFC 8509 sentinel check on validated
	// answers.  Wired from the resolver; nil in tests (the sentinel then
	// never applies).
	trustedRootKeyTag func(uint16) bool
}

// Wrap implements Wrapper.
func (m *CacheLookup) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		qname := qctx.Qname
		qtype := qctx.Qtype
		qclass := qctx.Qclass
		ecsOpt := qctx.ECSOpt

		entry, found, isExpired := m.store.Get(qname, qtype, qclass, ecsOpt)
		if !found {
			return m.synthesizeNegative(ctx, qctx, next)
		}

		// Fresh hit — serve immediately.
		if !isExpired {
			// Prefetch if TTL is below threshold, BEFORE buildCacheResponse
			// releases the entry — ShouldPrefetch reads its timestamp/TTL.
			// startThrottled keeps the in-flight check before the cooldown's
			// timestamp side effect — burning the cooldown on a refresh that
			// never starts (already in flight) would throttle the key for
			// nothing.
			if m.refresh.canStart() && entry.ShouldPrefetch(config.DefaultPrefetchThresholdPercent) &&
				m.refresh.startThrottled(qname, qtype, qclass, ecsOpt) {
				m.refresh.spawnPrefetch("prefetch fresh-hit", qname, qtype, qclass, ecsOpt)
			}
			qctx.Res = buildCacheResponse(qctx, entry, false, m.trustedRootKeyTag)
			qctx.Result = stats.ResultHit // journal rcode comes from the served response (negative-cache NXDOMAIN → 3)
			return nil
		}

		// Expired.

		// Can serve stale.
		if entry.CanServeExpired(config.DefaultStaleMaxAge) {
			qctx.Res = buildCacheResponse(qctx, entry, true, m.trustedRootKeyTag)

			// PreferStale: return stale immediately, refresh in background.
			// The cooldown applies here too: a key whose refreshes fail must
			// not re-refresh at full query rate (refresh storm on an
			// upstream outage).
			if m.preferStale && m.refresh.canStart() {
				if m.refresh.startThrottled(qname, qtype, qclass, ecsOpt) {
					m.refresh.spawnPrefetch("stale prefetch", qname, qtype, qclass, ecsOpt)
				}
				qctx.Result = stats.ResultStale
				return nil
			}

			// Default: try a quick foreground refresh, fall back to stale.
			if !m.refresh.canStart() || !m.refresh.startThrottled(qname, qtype, qclass, ecsOpt) {
				qctx.Result = stats.ResultStale
				return nil
			}

			return m.refresh.serveExpiredWithRefresh(qctx, qname, qtype, qclass, ecsOpt)
		}

		// Expired and cannot serve stale — let the resolver handle it.
		// The entry is dropped without being served: release the pooled
		// TTL-offset slice and the pooled response wire
		// (buildCacheResponse would have released both), and mark the query
		// so CacheStore's error-path fallback skips the doomed re-Get.
		qctx.CacheExpiredUnservable = true
		entry.ReleaseOffsets()
		pool.ReleaseWire(entry.ResponseWire)
		cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
		pool.ReleaseWire(entry.NoDNSSECWire)
		cache.ReleaseEntry(entry)
		return next.ServeDNS(ctx, qctx)
	})
}

// synthesizeNegative answers a cache miss from the RFC 8198 aggressive index:
// a cached, signature-verified NSEC/NSEC3 range may deny the name outright, or
// the cache-deduced wildcard (§5.3) may carry the answer.  Synthesized
// responses are written through the normal cache path so repeat queries take
// the plain hit path; any gap (feature off, CD bit, DNS64 AAAA, index miss,
// store race) falls back to normal resolution — RFC 8198 App. A: "If errors
// happen in an aggressive negative caching algorithm, resolvers MUST fall back
// to resolve the query as usual."
func (m *CacheLookup) synthesizeNegative(ctx context.Context, qctx *handler.QueryContext, next handler.QueryHandler) error {
	// RFC 8020 NXDOMAIN cut — independent of aggressive_nsec: a cached
	// NXDOMAIN denies its whole subtree (rcode semantics, no DNSSEC angle;
	// DNS64 never synthesizes for NXDOMAIN per RFC 6147 §5.1.2).  Only the
	// DNSSEC-based RFC 8198 syntheses honor the CD-bit rule (App. A).
	if qctx.Qclass == dns.ClassINET {
		if !qctx.Req.CheckingDisabled && (!m.dns64 || qctx.Qtype != dns.TypeAAAA) && m.aggressiveNSEC {
			if rcode, authority, ok := m.store.SynthesizeNegative(qctx.Qname, qctx.Qtype, qctx.Qclass); ok {
				// RFC 8198: the denial is built from signature-verified
				// NSEC/NSEC3 records — a proof-backed validated negative.
				return m.serveSynthesized(ctx, qctx, nil, authority, rcode, true, next)
			}
			// The wildcard index holds only general answers (scope 0, see
			// handler.StoreIfCacheable), so it serves every client — ECS
			// clients included; gating it on "no client ECS" left it
			// unreachable under the default ECS configuration.
			if answer, authority, ok := m.store.SynthesizeWildcard(qctx.Qname, qctx.Qtype, qctx.Qclass); ok {
				// A synthesized wildcard answer is a validated positive — no
				// rcode override; AD follows the serve-path gates (RFC 6840 §5.8).
				return m.serveSynthesized(ctx, qctx, answer, authority, dns.RcodeSuccess, true, next)
			}
		}
		if anc, ok := m.store.NegativeAncestor(qctx.Qname); ok {
			// anc.SOA == nil is NegativeAncestor's SOA-less branch (see
			// cache/nxdomain.go): unreachable via Set today, but an
			// unconditional Header() deref here would panic every query the
			// moment that invariant loosens (RFC 9520-style negatives) —
			// guard it and synthesize a SOA-less cut instead.
			var authority []dns.RR
			if anc.SOA != nil {
				anc.SOA.Header().TTL = uint32(anc.TTL) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
				authority = append(authority, anc.SOA)
			}
			// RFC 8020 §2: a signed zone's ancestor NXDOMAIN carries
			// NSEC/NSEC3 records that authenticate the descendant's
			// non-existence — they MUST be returned to DO=1 clients (the
			// serve path filters them for DO=0, RFC 4035 §3.2.1).  The
			// validated flag rides the proof: only a signature-verified
			// ancestor denial asserts AD downstream (RFC 6840 §5.8) — an
			// unvalidated rcode-semantics cut never does.
			authority = append(authority, anc.Proof...)
			if log.IsDebug() {
				log.Debugf("CACHE: RFC 8020 NXDOMAIN cut for %s (denied ancestor cached, proof=%d, validated=%t)", qctx.Qname, len(anc.Proof), anc.Validated)
			}
			return m.serveSynthesized(ctx, qctx, nil, authority, dns.RcodeNameError, anc.Validated, next)
		}
	}
	return next.ServeDNS(ctx, qctx)
}

// serveSynthesized persists a synthesized response as a regular cache entry
// (the SOA carries the RFC 2308 §5 negative TTL where present) and serves it
// via the plain cache-hit path; a store race (eviction, ECS key) falls
// through to normal resolution.  validated drives the cached entry's AD
// eligibility: true only where the synthesis is cryptographically backed
// (RFC 8198) or rides a validated ancestor denial (RFC 8020 §2).
func (m *CacheLookup) serveSynthesized(ctx context.Context, qctx *handler.QueryContext, answer, authority []dns.RR, rcode uint16, validated bool, next handler.QueryHandler) error {
	// RFC 4035 §5.3.3: a validated entry lives no longer than its proof's
	// remaining signature validity — the same cap the StoreIfCacheable
	// funnel applies to every upstream-sourced validated write (this writer
	// synthesizes from cached proofs, so the funnel's other gates — ECS
	// echo, upstream EDE — have no upstream exchange to check; the layering
	// keeps the TTL rule out of the cache package).
	if validated {
		dnssec.CapValidatedTTL(answer, authority, nil)
	}
	m.store.Set(qctx.Qname, qctx.Qtype, qctx.Qclass, qctx.ECSOpt,
		answer, authority, nil, validated, rcode)
	if entry, found, expired := m.store.Get(qctx.Qname, qctx.Qtype, qctx.Qclass, qctx.ECSOpt); found && !expired {
		qctx.Res = buildCacheResponse(qctx, entry, false, m.trustedRootKeyTag)
		qctx.Result = stats.ResultHit
		return nil
	} else if found {
		// A store race left an expired (or 0-TTL) entry: release its
		// pooled slices instead of orphaning them to the GC.
		entry.ReleaseOffsets()
		pool.ReleaseWire(entry.ResponseWire)
		cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
		pool.ReleaseWire(entry.NoDNSSECWire)
		cache.ReleaseEntry(entry)
	}
	return next.ServeDNS(ctx, qctx)
}

// buildCacheResponse builds a response from a cached entry, marking the
// stale-answer EDE (RFC 8914 code 3, Stale Answer) when serving expired data. Shared by
// CacheLookup and CacheStore.  It is the entry's last reader: the response
// moves the wire, so the entry shell returns to the pool here — callers must
// not touch the entry after this call.
func buildCacheResponse(qctx *handler.QueryContext, entry *cache.Entry, isExpired bool, trustedRootKeyTag func(uint16) bool) *dns.Msg {
	// RFC 4035 §4.3: a DO=0 client (and a query that does not itself name a
	// DNSSEC type, §3.2.1) takes the entry's precomputed proof-stripped wire
	// twin — the serve gate below sees ResHasDNSSEC=false and the response
	// rides the direct-wire fast path instead of paying the per-hit
	// Unpack+filter of the RRSIG-heavy raw wire.  The unused raw wire and
	// its offsets go back to their pools; the stripped variant releases its
	// own offsets inside BuildPrePackedStrippedResponse.
	var msg *dns.Msg
	if entry.NoDNSSECWire != nil && !handler.DNSSECIncluded(qctx) {
		qctx.ResHasDNSSEC = false
		pool.ReleaseWire(entry.ResponseWire)
		cache.ReleaseTTLOffsets(entry.TTLOffsets)
		entry.TTLOffsets = nil
		msg = handler.BuildPrePackedStrippedResponse(qctx.Req, entry, isExpired)
	} else {
		qctx.ResHasDNSSEC = entry.HasDNSSEC
		msg = handler.BuildPrePackedResponse(qctx.Req, entry, isExpired)
	}

	// RFC 9824 §5.1: EDNS is a hop-by-hop signal — a cached NXDOMAIN whose
	// rcode was restored from a compact answer's NXNAME signal may be shown
	// as NXDOMAIN only to downstream clients that signaled CO; everyone
	// else (no EDNS included) gets the rcode reset to NOERROR (NODATA — the
	// entry's SOA authority is intact).  The patch hits both the msg field
	// (stats journal, unpack path) and the pre-packed wire nibble (the
	// direct-wire fast path serves the wire verbatim).
	if entry.CompactRestored && !qctx.Req.CompactAnswers && msg.Rcode == dns.RcodeNameError {
		msg.Rcode = dns.RcodeSuccess
		msg.Data[dns.MsgPrefixSize+3] &^= 0x0F
		if log.IsDebug() {
			log.Debugf("CACHE: RFC 9824 §5.1 rcode restoration reset for %s — non-CO client served NODATA", qctx.Qname)
		}
	}

	// RFC 7871 §7.3.2: answering from cache echoes the entry's stored
	// authoritative scope, not the client's hint and not a blanket 0.
	// Scope 0 is echoed too — the §7.3.1 authoritative-silent case, where
	// 0 is the CORRECT value.
	applyEchoScope(qctx, entry.Scope)

	if isExpired {
		qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorStaleAnswer, ExtraText: ""}
	}
	// RFC 8509 §2.2: the entry validated Secure — flip to SERVFAIL when the
	// leftmost sentinel label's tag check demands it.
	if trustedRootKeyTag != nil {
		msg = handler.ApplyRootKeySentinel(msg, qctx.Req, qctx.Qname, qctx.Qtype, qctx.Req.CheckingDisabled, entry.Validated, trustedRootKeyTag)
	}
	cache.ReleaseEntry(entry)
	return msg
}

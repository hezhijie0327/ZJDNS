package middleware

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// CacheStore wraps the inner chain and handles all post-resolution
// processing: building the DNS response from the resolution result, writing
// to the cache, recording request statistics, and triggering latency probes.
// On resolution errors it attempts a stale-cache fallback.
type CacheStore struct {
	store    cache.Store
	prober   handler.LatencyProber
	resolver handler.Resolver
}

// ecsMismatchCount samples the ECS-mismatch Warn — atomic, hot path.
var ecsMismatchCount atomic.Uint64

// Wrap implements Wrapper.
func (m *CacheStore) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		err := next.ServeDNS(ctx, qctx)

		// Already handled by an upstream middleware — nothing to do.
		// Gate on Res alone: every short-circuit path sets Res and returns
		// here (zone rules included — records-less ones set an empty
		// authoritative response); only a completed Resolution reaches the
		// build paths below.
		if qctx.Res != nil {
			return err
		}

		if !qctx.Resolved {
			return err
		}

		qr := qctx.ResolutionResult
		if qr.Err != nil {
			if errors.Is(qr.Err, resolver.ErrCIDRFilterRefused) {
				qctx.Res = m.buildCIDRRefused(qctx)
			} else {
				qctx.Res = m.buildError(qctx)
			}
			return err
		}

		qctx.Res = buildFreshResponse(qctx, qr, m.store, m.prober, m.resolver.IsTrustedRootKeyTag)
		return err
	})
}

// buildFreshResponse completes the post-resolution pipeline for a fresh
// result — the single implementation shared by the miss path (CacheStore)
// and the stale-refresh fast path (serveExpiredWithRefresh): resolution
// rcode + TC propagation, DNSSEC EDE, the RFC 6840 §5.8 AD gate, RFC 7871
// §7.3 ECS echo verification (mismatch → SERVFAIL, never cached) and the
// §7.3.2 scope echo, cache population through the single cacheability gate,
// the latency probe, DNSSEC-aware record filtering, and the upstream EDE
// pass-through.  Classifies the query as "miss" (or "error" on the ECS
// mismatch branch).
func buildFreshResponse(qctx *handler.QueryContext, qr *resolver.QueryResult, store cache.Store, prober handler.LatencyProber, trustedRootKeyTag func(uint16) bool) *dns.Msg {
	// Publish the result for the journal: the miss path's Resolution
	// middleware already set this field; the stale-refresh fast path never
	// runs Resolution, and without this assignment its refresh-completed
	// serves journal "miss" with no DNSSEC/Poisoned classification (the
	// same qr pointer — the miss-path assignment is idempotent).
	qctx.ResolutionResult = qr
	qname := qctx.Qname
	qtype := qctx.Qtype
	qclass := qctx.Qclass
	ecsOpt := qctx.ECSOpt
	// DNSSEC records stay in the response when the client set DO or asked
	// for a DNSSEC type outright (RFC 4035 §3.2.1).
	dnssecOK := handler.DNSSECIncluded(qctx)
	validated := qr.Validated

	msg := handler.BuildResponseMsg(qctx.Req)

	// Propagate the resolution rcode (e.g. NXDOMAIN from the authoritative
	// server or a compact NODATA restored per RFC 9824 §5.1).  BuildResponseMsg
	// always starts NOERROR — without this every upstream/recursive NXDOMAIN
	// was served as NODATA, and the cached wire lost the rcode entirely.
	if qr.Rcode != dns.RcodeSuccess {
		msg.Rcode = qr.Rcode
	}

	// RFC 9824 §5.1: EDNS is a hop-by-hop signal — a compact-restored
	// NXDOMAIN may be shown as NXDOMAIN only to downstream clients that
	// signaled the Compact Answers OK bit; everyone else gets the rcode
	// reset to NOERROR (the NXNAME proof stays in the authority section).
	// Mirrors the cache-hit path (buildCacheResponse); the fresh response
	// is built from fields (no pre-packed wire), so only the msg field
	// carries the rcode.
	if qr.CompactRestored && !qctx.Req.CompactAnswers && msg.Rcode == dns.RcodeNameError {
		msg.Rcode = dns.RcodeSuccess
		if log.IsDebug() {
			log.Debugf("CACHE: RFC 9824 §5.1 rcode restoration reset for %s — non-CO client served NODATA", qname)
		}
	}

	// Propagate TC: a truncated upstream answer carries partial RRsets —
	// the client must see the TC bit to know the answer is incomplete (and
	// retry over TCP); serving it with TC=0 presents a partial RRset as the
	// complete answer.  The result is refused from the cache by
	// StoreIfCacheable below.
	msg.Truncated = qr.Truncated

	// DNSSEC EDE for the response (the journal status is derived by the
	// Stats middleware from the resolution result).
	var dnssecEDECode uint16
	if !validated && qr.DNSSECEDE != 0 {
		dnssecEDECode = qr.DNSSECEDE
	}

	// RFC 5155 §9.2 / RFC 4035 §3.2.3: an opt-out (or asterisk) proof
	// denies the AD bit even though the walk validated.
	if validated && !qr.DNSSECADSuppressed && handler.ClientUnderstandsAD(qctx.Req) {
		// RFC 6840 §5.8: AD only for requesters that set DO or AD.
		msg.AuthenticatedData = true
	}

	// ECS for the response.
	responseECS := qr.ECS
	// RFC 7871 §7.3/§11.2: verify the upstream's echo against the ECS
	// actually sent upstream — the §7.1.1-clamped copy (qctx.ECSOutbound),
	// not the client's original wider prefix: an ECS-aware authority MUST
	// echo the clamped /24//56, and verifying against a client /32//128
	// would drop every legitimate response (→ SERVFAIL).  A mismatched
	// family/prefix/address means the response is not for the queried
	// subnet (spoofed or misrouted); serving it would poison the client's
	// cache.  VerifyECSResponse treats a nil side as "nothing to verify".
	if !edns.VerifyECSResponse(qctx.ECSOutbound, responseECS) {
		// Security-relevant event (spoofed or misrouted response) — sampled
		// Warn, not per-query: an upstream that consistently rewrites ECS
		// (or a spoofer) hits this branch at full query rate and would
		// flood the log otherwise.
		if n := ecsMismatchCount.Add(1); n%config.DefaultECSMismatchWarnEvery == 1 {
			log.Warnf("EDNS: ECS mismatch for %s — returning SERVFAIL (spoofed or misrouted, RFC 7871 §7.3) [%dth]", qname, n)
		}
		// Reuse the pooled msg built above — allocating a second one would
		// leak the first to the GC.
		msg.Rcode = dns.RcodeServerFailure
		qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorOther, ExtraText: "ECS response mismatch"}
		qctx.Result = stats.ResultError
		return msg
	}
	if responseECS == nil && ecsOpt != nil {
		responseECS = &edns.ECSOption{
			Family:       ecsOpt.Family,
			SourcePrefix: ecsOpt.SourcePrefix,
			ScopePrefix:  ecsOpt.ScopePrefix,
			Address:      slices.Clone(ecsOpt.Address),
		}
	}

	// RFC 7871 §7.3.2: the fresh-answer echo carries the authoritative's
	// SCOPE (qr.ECS is the verified upstream echo; nil = authoritative
	// silent → scope 0, the §7.3.1 implicitly-general case), never the
	// client's own hint.
	scope := uint8(0)
	if qr.ECS != nil {
		scope = qr.ECS.ScopePrefix
	}
	applyEchoScope(qctx, scope)

	// Cache population — the single cacheability gate (bogus results never
	// cached; validated RRsets TTL-capped per RFC 4035 §5.3.3).
	if handler.StoreIfCacheable(store, qname, qtype, qclass, ecsOpt, qr) && log.IsDebug() {
		log.Debugf("CACHE: populating cache for %s", qname)
	}

	qctx.Result = stats.ResultMiss

	// Latency probe.
	if prober != nil {
		prober.Start(qname, qtype, qr.Answer, qr.Authority, qr.Additional, validated, responseECS)
	}

	// Build response records.
	msg.Answer = zdnsutil.ProcessRecords(qr.Answer, 0, false, dnssecOK)
	msg.Ns = zdnsutil.ProcessRecords(qr.Authority, 0, false, dnssecOK)
	msg.Extra = zdnsutil.ProcessRecords(qr.Additional, 0, false, dnssecOK)

	if log.IsDebug() {
		rcode := qr.Rcode
		if rcode == 0 {
			rcode = dns.RcodeSuccess
		}
		log.Debugf("RESULT: %s %s | rcode=%s, answer=%d, validated=%t", qname, dns.TypeToString[qtype], dns.RcodeToString[rcode], len(qr.Answer), validated)
	}

	// Set EDE from DNSSEC or upstream.
	if dnssecEDECode != 0 {
		qctx.EDE = &dns.EDE{InfoCode: dnssecEDECode, ExtraText: qr.DNSSECEDEText}
	}
	if qctx.EDE == nil && qr.UpstreamEDE != nil {
		qctx.EDE = &dns.EDE{InfoCode: qr.UpstreamEDE.InfoCode, ExtraText: qr.UpstreamEDE.ExtraText}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: passing through EDE %d (%s) from upstream", qr.UpstreamEDE.InfoCode, dns.ExtendedErrorToString[qr.UpstreamEDE.InfoCode])
		}
	}

	// RFC 8509 §2.2: the response validated Secure — flip to SERVFAIL when
	// the leftmost sentinel label's key-tag check demands it.
	if trustedRootKeyTag != nil {
		msg = handler.ApplyRootKeySentinel(msg, qctx.Req, qname, qtype, qctx.Req.CheckingDisabled, validated, trustedRootKeyTag)
	}

	return msg
}

// applyEchoScope sets the response-echo ECS scope for the answer about to be
// served (RFC 7871 §7.3.2: echo the authoritative's scope, never the
// client's hint; 0 when the upstream sent none — §7.3.1's correct use of 0).
// The clone keeps shared default-ECS pointers untouched and is safe for
// everything downstream: cache keying and outbound queries key on
// SourcePrefix/Address only, and the Response middleware reads qctx.ECSOpt
// solely for the echo.
func applyEchoScope(qctx *handler.QueryContext, scope uint8) {
	if !qctx.ECSFromClient || qctx.ECSOpt == nil {
		return
	}
	qctx.ECSOpt = &edns.ECSOption{
		Family:       qctx.ECSOpt.Family,
		SourcePrefix: qctx.ECSOpt.SourcePrefix,
		ScopePrefix:  scope,
		Address:      slices.Clone(qctx.ECSOpt.Address),
	}
}

func (m *CacheStore) buildError(qctx *handler.QueryContext) *dns.Msg {
	qr := qctx.ResolutionResult
	qname := qctx.Qname
	qtype := qctx.Qtype
	ecsOpt := qctx.ECSOpt
	queryErr := qr.Err

	// Try cache fallback — fresh or stale.  Skipped when CacheLookup already
	// materialized and dropped this key's entry as expired-unservable: the
	// re-Get deterministically returns the same entry (see the flag doc).
	if !qctx.CacheExpiredUnservable {
		if entry, found, isExpired := m.store.Get(qname, qtype, qctx.Qclass, ecsOpt); found {
			if !isExpired || entry.CanServeExpired(config.DefaultStaleMaxAge) {
				if log.IsDebug() {
					log.Debugf("CACHE: serving cached result for %s, ttl_remaining=%d", qname, entry.RemainingTTL())
				}
				qctx.Result = stats.ResultError
				return buildCacheResponse(qctx, entry, isExpired, m.resolver.IsTrustedRootKeyTag)
			}
			// Entry cannot serve stale and is dropped — release the pooled
			// TTL-offset slice and response wire (buildCacheResponse would
			// have released both).
			entry.ReleaseOffsets()
			pool.ReleaseWire(entry.ResponseWire)
			cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
			pool.ReleaseWire(entry.NoDNSSECWire)
			cache.ReleaseEntry(entry)
		}
	}

	if log.IsDebug() {
		log.Debugf("RESULT: %s %s | rcode=SERVFAIL, no stale cache available", qname, dns.TypeToString[qtype])
	}

	msg := handler.BuildResponseMsg(qctx.Req)
	msg.Rcode = dns.RcodeServerFailure

	edeCode := dns.ExtendedErrorNetworkError
	if qr.DNSSECEDE != 0 {
		edeCode = qr.DNSSECEDE
		if log.IsDebug() {
			log.Debugf("SECURITY: using DNSSEC EDE %d from recursive resolver", edeCode)
		}
	} else if dnsErr, ok := errors.AsType[*resolver.DNSSECError](queryErr); ok {
		edeCode = dnsErr.EDECode
		if log.IsDebug() {
			log.Debugf("SECURITY: DNSSEC error mapped to EDE %d: %s (RFC 8914)", edeCode, dnsErr.Message)
		}
	}

	qctx.Result = stats.ResultError

	qctx.EDE = &dns.EDE{InfoCode: edeCode, ExtraText: qr.DNSSECEDEText}
	return msg
}

func (m *CacheStore) buildCIDRRefused(qctx *handler.QueryContext) *dns.Msg {
	qname := qctx.Qname
	qtype := qctx.Qtype

	if log.IsDebug() {
		log.Debugf("RESULT: %s %s | rcode=REFUSED, blocked by CIDR filtering", qname, dns.TypeToString[qtype])
	}

	msg := handler.BuildResponseMsg(qctx.Req)
	msg.Rcode = dns.RcodeRefused

	qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorBlocked, ExtraText: ""}
	qctx.Result = stats.ResultBlocked

	return msg
}

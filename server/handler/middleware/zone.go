package middleware

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/stats"
	"zjdns/internal/ttl"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// Zone evaluates zone rules against the incoming query.
// If a rule matches it short-circuits with a synthetic response
// (NXDOMAIN, REFUSED, or NOERROR with records).  If no rule matches,
// it delegates to the next handler.
type Zone struct {
	evaluator  handler.ZoneEvaluator
	tagMatcher func(qname string, ip net.IP) map[string]bool

	// destructiveNames is built once per instance on first use — package
	// init would freeze the brand before main applies a
	// `-X main.ProjectName` override, leaving the rebranded destructive
	// endpoints ungated (see config.DestructiveCHAOSEndpoints).
	destructiveOnce  sync.Once
	destructiveNames map[string]struct{}
}

// wildcardPrefix is the zone-rule wildcard marker (matches zone package).
const wildcardPrefix = "*."

// chaosDenialCount samples the destructive-CHAOS denial Warn.
var chaosDenialCount atomic.Uint64

// destructiveSet returns the CHAOS control endpoints that mutate server
// state (cache/latency flush, stats reset, DNSCrypt key reset), built on
// first use — the per-query cost stays one map lookup.
func (m *Zone) destructiveSet() map[string]struct{} {
	m.destructiveOnce.Do(func() {
		base := strings.ToLower(config.DefaultProjectName)
		set := make(map[string]struct{}, len(config.DestructiveCHAOSEndpoints))
		for _, ep := range config.DestructiveCHAOSEndpoints {
			set[base+"."+ep] = struct{}{}
		}
		m.destructiveNames = set
	})
	return m.destructiveNames
}

// isDestructiveChaosName reports whether the qname is one of the CHAOS
// control endpoints that mutate server state. Case-insensitive:
// zone-rule matching is case-insensitive too, so a case-variant query
// (e.g. "zjdns.cache.clear") would otherwise bypass the loopback gate
// below.
func (m *Zone) isDestructiveChaosName(qname string) bool {
	// qctx.Qname is canonical lowercase by the pipeline contract — no re-normalization.
	_, ok := m.destructiveSet()[qname]
	return ok
}

// rewriteOwnerNames rewrites RR owner names that exactly match from, setting
// them to the target name — wildcard zone rules store answers under
// "*.<domain>" and must serve them with the queried name as the owner
// (RFC 1034 §4.3.3).
// The RRs are freshly unpacked per query, so in-place mutation is safe.
func rewriteOwnerNames(rrs []dns.RR, from, to string) []dns.RR {
	for _, rr := range rrs {
		if rr != nil && dns.EqualName(rr.Header().Name, from) {
			rr.Header().Name = to
		}
	}
	return rrs
}

// Wrap implements Wrapper.
func (m *Zone) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		qname := qctx.Qname
		qtype := qctx.Qtype
		qclass := qctx.Qclass

		var matchedTags map[string]bool
		if m.tagMatcher != nil {
			matchedTags = m.tagMatcher(qname, qctx.ClientIP)
		}

		if log.IsDebug() {
			log.Debugf("ZONE: evaluating rules for %s qtype=%s client=%s tags=%v", qname, dns.TypeToString[qtype], qctx.ClientIP, matchedTags)
		}

		zoneResult := m.evaluator.Evaluate(qname, qtype, qclass, matchedTags, qctx.ClientIP)
		if !zoneResult.Matched {
			// Special-use registry handling lives in the dedicated Special
			// middleware (mounted inside Zone): an operator zone rule for a
			// registry name outranks the registry default — the RFC's
			// "configuration option to enable upstream resolution"
			// (RFC 6761 §6.1.4/§6.2.4).
			return next.ServeDNS(ctx, qctx)
		}

		// Destructive CHAOS endpoints (.cache.clear / .dnscrypt.clear) flush
		// the cache and reset keys — any client that can reach a listener
		// could otherwise trigger them remotely. Loopback-only.
		if m.isDestructiveChaosName(qname) && (qctx.ClientIP == nil || !qctx.ClientIP.IsLoopback()) {
			// Sampled: any remote client can spam these names, each carrying
			// attacker-chosen context — a per-packet Warn is a log-flood
			// vector.
			if n := chaosDenialCount.Add(1); n%config.DefaultChaosDenialWarnEvery == 1 {
				log.Warnf("SECURITY: denying destructive CHAOS query %s from non-loopback client %s [%dth denial]", qname, qctx.ClientIP, n)
			}
			response := handler.BuildResponseMsg(qctx.Req)
			response.Rcode = dns.RcodeRefused
			qctx.Res = response
			qctx.Result = stats.ResultZone // journal the policy denial like a zone-rule match
			return nil
		}

		if log.IsDebug() {
			log.Debugf("ZONE: matched rule for %s -> domain=%s rcode=%d", qname, zoneResult.Domain, zoneResult.Rcode)
		}

		qctx.Result = stats.ResultZone

		// Non-success rcode → build error response.
		if zoneResult.Rcode != dns.RcodeSuccess {
			if log.IsDebug() {
				log.Debugf("RESULT: %s %s | rcode=%s, blocked by zone rule", qname, dns.TypeToString[qtype], dns.RcodeToString[uint16(zoneResult.Rcode)]) //nolint:gosec // G115: DNS rcode — protocol-bounded uint16
			}
			response := handler.BuildResponseMsg(qctx.Req)
			response.Rcode = uint16(zoneResult.Rcode) //nolint:gosec // G115: DNS rcode — protocol-bounded uint16
			if len(zoneResult.Authority) > 0 || len(zoneResult.Additional) > 0 {
				// Freshly cloned per hit (cloneRRs) — deduct in place, no re-clone.
				elapsed := ttl.Elapsed(zoneResult.CreatedAt)
				response.Ns = zoneResult.Authority
				response.Extra = zoneResult.Additional
				ttl.DeductInPlace(response.Ns, elapsed)
				ttl.DeductInPlace(response.Extra, elapsed)
			}
			// EDE 15 Blocked: operator policy refusal — EDE 4 (Forged
			// Answer) is reserved for tampered-answer detection and would
			// mislead clients and monitoring (RFC 8914 §4.5).
			qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorBlocked, ExtraText: ""}
			qctx.Res = response
			return nil
		}

		// Successful zone response with records.
		hasRecords := len(zoneResult.Answer) > 0 || len(zoneResult.Authority) > 0 || len(zoneResult.Additional) > 0
		if hasRecords {
			response := handler.BuildResponseMsg(qctx.Req)
			// Zone rules are served authoritatively by this server — the AA
			// bit is required for RESINFO responses (RFC 9606 §3: AA MUST be
			// set on the resolver's own records) and matches the semantics
			// of local policy data.
			response.Authoritative = true
			// Freshly cloned per hit (cloneRRs) — deduct in place, no re-clone.
			elapsed := ttl.Elapsed(zoneResult.CreatedAt)
			response.Answer = zoneResult.Answer
			response.Ns = zoneResult.Authority
			response.Extra = zoneResult.Additional
			ttl.DeductInPlace(response.Answer, elapsed)
			ttl.DeductInPlace(response.Ns, elapsed)
			ttl.DeductInPlace(response.Extra, elapsed)
			response.Rcode = dns.RcodeSuccess
			// RFC 1034 §4.3.3: a wildcard match serves the stored records
			// with the QUERIED name as owner — the wildcard rule's records
			// carry the literal "*.<domain>" owner (the stored Domain has no
			// "*." prefix — LoadRules strips it), which must be rewritten
			// before serving.
			if zoneResult.Wildcard {
				wildOwner := wildcardPrefix + zoneResult.Domain
				response.Answer = rewriteOwnerNames(response.Answer, wildOwner, qname)
				response.Ns = rewriteOwnerNames(response.Ns, wildOwner, qname)
				response.Extra = rewriteOwnerNames(response.Extra, wildOwner, qname)
			}
			// Operator-configured zone rules are legitimate policy, not
			// security forgeries — omit EDE so clients don't misclassify.
			qctx.Res = response
			if log.IsDebug() {
				log.Debugf("RESULT: %s %s | rcode=NOERROR (zone), answer=%d", qname, dns.TypeToString[qtype], len(zoneResult.Answer))
			}
			return nil
		}

		// Records-less rule (Rcode=0): authoritative NODATA (RFC 9462 §6.4
		// resolver.arpa is served this way). The question is never rewritten.
		response := handler.BuildResponseMsg(qctx.Req)
		response.Authoritative = true
		qctx.Res = response
		return nil
	})
}

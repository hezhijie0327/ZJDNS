package middleware

import (
	"context"
	"zjdns/edns"
	"zjdns/internal/dns64"
	"zjdns/internal/log"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// DNS64 synthesises AAAA records from A-record answers when the
// original AAAA query returned no answer records and DNS64 is configured.
// It wraps the Resolution middleware — after resolution completes, it
// checks if DNS64 synthesis is needed and performs a secondary A lookup.
type DNS64 struct {
	synthesizer *dns64.Synthesizer
	secondary   *handler.Secondary
}

// Wrap implements Wrapper.
func (m *DNS64) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		// Let resolution complete first.
		err := next.ServeDNS(ctx, qctx)

		if m.synthesizer == nil || !qctx.Resolved {
			return err
		}

		qr := qctx.ResolutionResult

		if qctx.Qtype != dns.TypeAAAA {
			return err
		}
		// RFC 6147 §5.1.2: NXDOMAIN is handled by normal DNS operation —
		// the name does not exist, synthesis must not turn it into an
		// answer-carrying NXDOMAIN (invalid per RFC 1035).
		if qr.Rcode == dns.RcodeNameError {
			return err
		}
		// RFC 6147 §5.1.1/§5.1.4: a real AAAA answer needs no synthesis;
		// the default exclude list treats IPv4-mapped AAAA (::ffff:0:0/96)
		// as excluded — an answer consisting solely of them must be treated
		// as empty so synthesis proceeds, and a mixed answer serves only
		// the usable records (the responder MUST NOT return the offending
		// AAAA records).
		if hasUsableAAAA(qr.Answer) {
			qr.Answer = dropOffendingAAAAs(qr.Answer)
			return err
		}

		// RFC 6147 §5.5 step 3: a client that sets CD (and DO) wants to
		// validate and synthesize on its own — vDNS64 MUST NOT perform
		// synthesis (synthesized AAAA would fail the client's validation
		// anyway, §5.3 case 7).  Real AAAA answers above are passed through
		// untouched: the gate applies to synthesis only.  Failed upstream
		// exchanges are likewise served as received for such clients.
		if qctx.Req.CheckingDisabled && qctx.ClientRequestedDNSSEC {
			// The raw NODATA must not enter the cache either: the key carries
			// no CD dimension and CacheLookup sits before this middleware, so
			// a stored NODATA would suppress synthesis for every non-CD
			// client for the entry's full TTL.
			qr.Cacheable = false
			if log.IsDebug() {
				log.Debugf("DNS64: skipping synthesis for %s — CD+DO query (RFC 6147 §5.5)", qctx.Qname)
			}
			return err
		}

		// RFC 6147 §5.1.2/§5.1.3: any rcode other than NXDOMAIN — and a
		// failed or timed-out upstream exchange, which §5.1.3 treats as
		// SERVFAIL — is processed as though the rcode were 0 with an EMPTY
		// answer section: synthesis proceeds from the A lookup.  (Deployed
		// authorities answer AAAA queries for A-only names with every kind
		// of error — RFC 4074.)  Only the answer section is cleared, RFC-
		// literally: an authority-section SOA, where one exists, keeps
		// capping the synthesized TTL.
		if qr.Err != nil || qr.Rcode != dns.RcodeSuccess {
			if log.IsDebug() {
				log.Debugf("DNS64: treating failed AAAA lookup for %s as empty answer (RFC 6147 §5.1.2/§5.1.3)", qctx.Qname)
			}
			qr.Err = nil
			qr.Rcode = dns.RcodeSuccess
			qr.Answer = nil
		}

		// qctx.Qname is canonical (the form cache keys require) — cache.Get
		// and store.Set both key on it directly.
		qname := qctx.Qname
		qclass := qctx.Qclass
		ecsOpt := qctx.ECSOpt

		// Perform the secondary A lookup through the shared cache-first /
		// singleflight helper.  A cached NODATA answer (empty Answer)
		// short-circuits the lookup — no upstream re-query per AAAA miss.
		aqr := m.secondary.Lookup(ctx, qname, dns.TypeA, qclass, ecsOpt)

		if aqr != nil && aqr.Err == nil && len(aqr.Answer) > 0 {
			qr.Answer, qr.Authority, qr.Additional = m.synthesizer.Synthesize(
				qr.Authority, aqr.Answer, aqr.Authority, aqr.Additional,
			)
			// The synthesized answer replaces the empty answer of the
			// original rcode (§5.1.2 treats non-NXDOMAIN rcodes as empty
			// answers) — the served response is a positive NOERROR.
			qr.Rcode = dns.RcodeSuccess
			// The synthesized answer is keyed (qname, AAAA, class, ECS) with
			// no CD dimension, and CacheLookup sits before this middleware —
			// a CD+DO hit would serve stored synthesis the §5.5 gate never
			// saw.  Re-synthesize per miss instead: the A answer is cached
			// anyway, synthesis is CPU-only.
			qr.Cacheable = false
			// The served content now derives from the A lookup — the AAAA
			// response's AD assertion must not carry over to synthesized
			// records (RFC 6147: synthesized data is not validated as-is).
			qr.Validated = qr.Validated && aqr.Validated
			// RFC 5155 §9.2: an AD-ineligible input (opt-out-suppressed
			// validation) makes the synthesized result AD-ineligible —
			// sticky OR, mirroring the resolver's CNAME aggregation.
			qr.DNSSECADSuppressed = qr.DNSSECADSuppressed || aqr.DNSSECADSuppressed
			// The ZJDNS fallback no-cache mark (EDE 65280) must propagate
			// from EITHER input like the resolver's CNAME aggregation: an
			// A or AAAA answer carrying it marks the synthesized result
			// too — without this a fallback-provenance record gains a
			// full-TTL cache life through DNS64 synthesis.
			if !edns.IsZJDNSNoCacheEDE(qr.UpstreamEDE) && edns.IsZJDNSNoCacheEDE(aqr.UpstreamEDE) {
				qr.UpstreamEDE = aqr.UpstreamEDE
			}
			if log.IsDebug() {
				log.Debugf("DNS64: synthesized %d AAAA records for %s", len(qr.Answer), qname)
			}
		} else if log.IsDebug() {
			// The whole reason build (incl. the wrapped-error string) stays
			// inside the gate — the AAAA-miss path runs per query.
			reason := "no A answers"
			if aqr == nil {
				reason = "A lookup unavailable"
			} else if aqr.Err != nil {
				reason = aqr.Err.Error()
			}
			log.Debugf("DNS64: skipping synthesis for %s (qtype=%d): %s", qname, qctx.Qtype, reason)
		}

		return err
	})
}

// hasUsableAAAA reports whether the answer carries at least one non-excluded
// AAAA record (RFC 6147 §5.1.4: IPv4-mapped ::ffff:0:0/96 is the default
// exclude entry — unusable placeholders that must not stop synthesis).
func hasUsableAAAA(answer []dns.RR) bool {
	for _, rr := range answer {
		if aaaa, ok := rr.(*dns.AAAA); ok && !aaaa.Addr.Is4In6() {
			return true
		}
	}
	return false
}

// dropOffendingAAAAs removes the excluded-range AAAA records from a mixed
// real answer (RFC 6147 §5.1.4: the responder MUST NOT return the offending
// AAAA records; the usable ones serve as-is).  Non-AAAA records — CNAME
// chain links — are untouched; the input slice is shared with the resolver's
// result, so filtering allocates only when something is actually dropped.
func dropOffendingAAAAs(answer []dns.RR) []dns.RR {
	offending := false
	for _, rr := range answer {
		if aaaa, ok := rr.(*dns.AAAA); ok && aaaa.Addr.Is4In6() {
			offending = true
			break
		}
	}
	if !offending {
		return answer
	}
	out := make([]dns.RR, 0, len(answer))
	for _, rr := range answer {
		if aaaa, ok := rr.(*dns.AAAA); ok && aaaa.Addr.Is4In6() {
			continue
		}
		out = append(out, rr)
	}
	return out
}

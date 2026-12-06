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
		// RFC 6147 §5.1.5: synthesis is needed when the AAAA response
		// carries no AAAA record — including CNAME/DNAME chains without a
		// terminating AAAA (the common CDN/ALIAS shape); skipping those
		// leaves IPv6-only clients with NODATA.  A real
		// AAAA answer needs no synthesis; §5.1.2's "treat other rcodes as
		// empty answer" is left alone — SERVFAIL/timeout synthesis from a
		// failed lookup would mask genuine outages.
		if qr.Err != nil {
			return err
		}
		// RFC 6147 §5.1.2: NXDOMAIN is handled by normal DNS operation —
		// the name does not exist, synthesis must not turn it into an
		// answer-carrying NXDOMAIN (invalid per RFC 1035).
		if qr.Rcode == dns.RcodeNameError {
			return err
		}
		// RFC 6147 §5.1.4: the default exclude list treats IPv4-mapped
		// AAAA (::ffff:0:0/96) as excluded — an answer consisting solely of
		// them must be treated as empty so synthesis proceeds.
		if hasUsableAAAA(qr.Answer) {
			return err
		}

		// RFC 6147 §5.5 step 3: a client that sets CD (and DO) wants to
		// validate and synthesize on its own — vDNS64 MUST NOT perform
		// synthesis (synthesized AAAA would fail the client's validation
		// anyway, §5.3 case 7).  Real AAAA answers above are passed through
		// untouched: the gate applies to synthesis only.
		if qctx.Req.CheckingDisabled && qctx.ClientRequestedDNSSEC {
			if log.IsDebug() {
				log.Debugf("DNS64: skipping synthesis for %s — CD+DO query (RFC 6147 §5.5)", qctx.Qname)
			}
			return err
		}

		// qctx.Qname is canonical (the form cache keys require) — cache.Get
		// and store.Set both key on it directly.
		qname := qctx.Qname
		qclass := qctx.Qclass
		ecsOpt := qctx.ECSOpt
		dnssecOK := qctx.ClientRequestedDNSSEC

		// Perform the secondary A lookup through the shared cache-first /
		// singleflight helper.  A cached NODATA answer (empty Answer)
		// short-circuits the lookup — no upstream re-query per AAAA miss.
		aqr := m.secondary.Lookup(ctx, qname, dns.TypeA, qclass, ecsOpt, dnssecOK)

		if aqr != nil && aqr.Err == nil && len(aqr.Answer) > 0 {
			qr.Answer, qr.Authority, qr.Additional = m.synthesizer.Synthesize(
				qr.Authority, aqr.Answer, aqr.Authority, aqr.Additional,
			)
			// The synthesized answer replaces the empty answer of the
			// original rcode (§5.1.2 treats non-NXDOMAIN rcodes as empty
			// answers) — the served response is a positive NOERROR.
			qr.Rcode = dns.RcodeSuccess
			// The served content now derives from the A lookup — the AAAA
			// response's AD assertion must not carry over to synthesized
			// records (RFC 6147: synthesized data is not validated as-is).
			qr.Validated = qr.Validated && aqr.Validated
			// Defense marks must propagate like the resolver's CNAME
			// aggregation (AND semantics): an A answer served under a
			// defense-uncertain mark (EDE 65281, no-cache) must mark the
			// synthesized AAAA too — without this a poisoned A record
			// gains a full-TTL cache life through DNS64 synthesis.
			if qr.UpstreamEDE == nil && edns.IsZJDNSNoCacheEDE(aqr.UpstreamEDE) {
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

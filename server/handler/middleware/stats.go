package middleware

import (
	"context"
	"errors"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
)

// Stats materialises the request journal record after the chain returns.
// It is the ONLY recording site: middleware classify their outcome by
// setting qctx.Result (the stats.Result* constants), and this layer turns
// the classification (plus the final response) into a single RequestRecord.
// Queries rejected before any classification (qctx.Result empty, no error —
// e.g. the EDNS BADVERS path) are not journaled.
//
// Recording happens once, at the outermost layer, so Elapsed covers
// the full chain including EDNS finalisation.
type Stats struct {
	store cache.Store
}

// Wrap implements Wrapper.
func (m *Stats) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		err := next.ServeDNS(ctx, qctx)

		result := qctx.Result
		if result == "" && err != nil {
			// The chain broke before any middleware built a response —
			// ServeDNS turns this into a SERVFAIL after we return.
			result = stats.ResultError
		}
		if result == "" {
			return err
		}

		rcode := int(dns.RcodeServerFailure)
		if qctx.Res != nil {
			rcode = int(qctx.Res.Rcode)
		}

		rec := stats.AcquireRequestRecord()
		rec.Qname = qctx.Qname
		rec.Protocol = qctx.Protocol
		rec.Result = result
		rec.Rcode = rcode
		rec.Elapsed = handler.Elapsed(qctx.StartTime)
		if qr := qctx.ResolutionResult; qr != nil {
			switch result {
			case stats.ResultMiss:
				// Resolution metadata, exactly as the miss path always
				// journalled it (refresh-completed serves count as misses).
				rec.Poisoned = qr.Poisoned
				rec.DNSSECStatus = dnssecStatusFor(qr)
			case stats.ResultError:
				// DNSSEC failures are marked bogus; other errors carry no
				// DNSSEC classification (network failures are not
				// validation verdicts).
				rec.DNSSECStatus = dnssecBogusFor(qr)
			}
		}
		m.store.RecordRequest(rec)
		stats.ReleaseRequestRecord(rec)
		return err
	})
}

// dnssecStatusFor derives the journal's DNSSEC classification from a
// successfully resolved result: secure when validated, bogus when the result
// carries a DNSSEC validation verdict (dnssec.ValidationEDE), insecure
// otherwise — provably unsigned, or no verdict reached at all.
func dnssecStatusFor(qr *resolver.QueryResult) string {
	switch {
	case qr.Validated:
		return config.DNSSECStatusSecure
	case dnssec.ValidationEDE(qr.DNSSECEDE):
		return config.DNSSECStatusBogus
	default:
		return config.DNSSECStatusInsecure
	}
}

// dnssecBogusFor reports "bogus" when a failed resolution is a DNSSEC
// validation failure — a verdict EDE on the result, or a DNSSECError whose
// code is one (the type also carries an upstream's non-DNSSEC EDE) — ""
// otherwise: network failures are not validation verdicts.
func dnssecBogusFor(qr *resolver.QueryResult) string {
	if dnssec.ValidationEDE(qr.DNSSECEDE) {
		return config.DNSSECStatusBogus
	}
	if dnsErr, ok := errors.AsType[*resolver.DNSSECError](qr.Err); ok && dnssec.ValidationEDE(dnsErr.EDECode) {
		return config.DNSSECStatusBogus
	}
	return ""
}

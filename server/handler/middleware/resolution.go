package middleware

import (
	"context"
	"errors"
	"zjdns/internal/log"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// Resolution is the terminal handler.  It performs upstream or
// recursive DNS resolution via the Resolver interface, with singleflight
// deduplication of concurrent identical queries (handler.PendingRequests).
//
// Resolution is the innermost middleware — it ignores the next
// handler and always produces a resolution result.
type Resolution struct {
	resolver handler.Resolver
	pending  *handler.PendingRequests
}

// Wrap implements Wrapper.  The next handler is ignored — this middleware
// is terminal.
func (m *Resolution) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		// Guard against nil resolver.
		if m.resolver == nil {
			if log.IsDebug() {
				log.Debugf("RECURSION: resolver not set — returning SERVFAIL")
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeServerFailure
			qctx.Res = msg
			return nil
		}

		qname := qctx.Qname
		qtype := qctx.Qtype
		qclass := qctx.Qclass
		ecsOpt := qctx.ECSOpt
		dnssecOK := qctx.ClientRequestedDNSSEC
		// RFC 4035 §5.5: the client's CD bit rides into resolution on the
		// question — with dnssec_enforce on, CD=1 must receive the full
		// response even when validation failed, CD=0 still SERVFAILs.
		cd := qctx.Req.CheckingDisabled

		question := handler.Question{Name: qname, Qtype: qtype, Qclass: qclass, CD: cd, Algo: qctx.AlgoSignal}

		// Singleflight dedup: if another goroutine is already resolving the
		// same query, wait for its result.  dnssecOK never reaches the
		// resolver — it exists purely as a key differentiator, so CD folds
		// into it: a CD=0 enforce-SERVFAIL and a CD=1 full response for the
		// same name must never share one dedup result.
		if m.pending != nil {
			if log.IsDebug() {
				log.Debugf("RECURSION: resolving %s %s", qname, dns.TypeToString[qtype])
			}
			qr := m.pending.DoJoin(qname, qtype, qclass, ecsOpt, dnssecOK || cd, func() *resolver.QueryResult {
				return m.resolver.Query(ctx, question, ecsOpt)
			})
			if qr == nil {
				// Defensive: a nil QueryResult with nil error would leave
				// ServeDNS returning nil (bridge guards it, but the error
				// would be lost) — surface a SERVFAIL instead.
				return errors.New("recursive resolution returned no result")
			}
			qctx.ResolutionResult = qr
			qctx.Resolved = true
			return nil
		}

		if log.IsDebug() {
			log.Debugf("RECURSION: resolving %s %s", qname, dns.TypeToString[qtype])
		}
		qr := m.resolver.Query(ctx, question, ecsOpt)
		if qr == nil {
			return errors.New("recursive resolution returned no result")
		}

		qctx.ResolutionResult = qr
		qctx.Resolved = true
		return nil
	})
}

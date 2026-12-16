package middleware

import (
	"context"
	"errors"
	"zjdns/internal/log"
	"zjdns/internal/stats"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// Resolution is the terminal handler.  It performs upstream or
// recursive DNS resolution via the Resolver interface, with singleflight
// deduplication of concurrent identical queries (handler.PendingRequests).
//
// Resolution is the innermost middleware — it ignores the next
// handler and always answers: REFUSED for a non-IN class, a resolution
// result otherwise.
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

		// CHAOS is served by zone rules alone (the introspection endpoints
		// and operator data): a query reaching this terminal in that class
		// was answered by none, and no upstream answers it for this server —
		// forwarding it leaked the query and came back an upstream-dependent
		// SERVFAIL.  REFUSED with EDE 18 Prohibited (RFC 8914 §4.19), the
		// ACL's vocabulary.
		if qclass != dns.ClassINET {
			if log.IsDebug() {
				log.Debugf("QUERY: refusing unanswered class %d query for %s — only zone rules serve it", qclass, qname)
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeRefused
			qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorProhibited, ExtraText: "only zone rules are served in this class"}
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		ecsOpt := qctx.ECSOpt
		// RFC 4035 §5.5: the client's CD bit rides into resolution on the
		// question — with dnssec_enforce on, CD=1 must receive the full
		// response even when validation failed, CD=0 still SERVFAILs.
		cd := qctx.Req.CheckingDisabled

		question := handler.Question{Name: qname, Qtype: qtype, Qclass: qclass, CD: cd, Algo: qctx.AlgoSignal}

		// Singleflight dedup: if another goroutine is already resolving the
		// same query, wait for its result.  CD is the key differentiator:
		// dnssec_enforce masks a bogus response into SERVFAIL only for CD=0,
		// so a CD=0 enforce-SERVFAIL and a CD=1 full response for the same
		// name must never share one dedup result.  The DO bit does not key —
		// it never reaches the resolver (the outbound query always sets DO;
		// records are filtered per client at serve time).
		if m.pending != nil {
			if log.IsDebug() {
				log.Debugf("RECURSION: resolving %s %s", qname, dns.TypeToString[qtype])
			}
			qr := m.pending.DoJoin(qname, qtype, qclass, ecsOpt, cd, func() *resolver.QueryResult {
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

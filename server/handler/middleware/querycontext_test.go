package middleware

import (
	"strings"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// initQuestion derives a hand-built QueryContext's canonical question
// fields — the test-side form of the ServeDNS entry contract (the Handler
// inlines the derivation on entry for pool reuse, so the production type
// carries no such method).
func initQuestion(qctx *handler.QueryContext) *handler.QueryContext {
	if qctx.Req == nil || len(qctx.Req.Question) == 0 {
		return qctx
	}
	qd := qctx.Req.Question[0]
	if qctx.Qname == "" {
		qctx.Qname = strings.ToLower(qd.Header().Name)
	}
	if qctx.Qtype == 0 {
		qctx.Qtype = dns.RRToType(qd)
	}
	if qctx.Qclass == 0 {
		qctx.Qclass = qd.Header().Class
	}
	return qctx
}

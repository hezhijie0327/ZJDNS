package middleware

import (
	"context"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/stats"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Validation rejects malformed DNS queries (domain too long,
// invalid labels, ANY/AXFR/IXFR query types) before any other processing.
// Invalid queries receive a REFUSED or FORMERR response with an EDE error
// code.  Every rejection builds its response via handler.BuildResponseMsg so
// the flags (RA in particular) match the other rejecting middlewares.
type Validation struct{}

// maxWireNameLen is the RFC 1035 §2.3.4 wire-form name limit (255 octets
// including the root octet).
const maxWireNameLen = 255

// wireNameLength returns the RFC 1035 §2.3.4 wire-form length (per-label
// length octets + label octets + root octet) of a presentation-form FQDN,
// or -1 when the name cannot be a valid wire name. Escaped octets (\DDD or
// \X) count as one octet.
func wireNameLength(name string) int {
	if !strings.HasSuffix(name, ".") {
		return -1
	}
	// The root name is exactly the root octet — the only legal
	// zero-length label ("a..b." stays invalid below).
	if name == "." {
		return 1
	}
	total := 1 // root octet
	labelLen := 0
	// Iterate the FULL name: the trailing dot terminates the final label.
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case c == '\\' && i+1 < len(name):
			// RFC 1035 §5.1: \DDD is one wire octet — consume all three
			// digits; a \X escape consumes its single follow byte. Either
			// way the escape counts one wire octet.
			if i+3 < len(name) && isDecimalTriplet(name[i+1:i+4]) {
				i += 3
			} else {
				i++
			}
			labelLen++
		case c == '.':
			if labelLen == 0 || labelLen > 63 {
				return -1
			}
			total += 1 + labelLen // length octet + label
			labelLen = 0
		default:
			labelLen++
		}
		if labelLen > 63 {
			return -1
		}
	}
	return total
}

// isDecimalTriplet reports whether s is exactly three decimal digits (the
// RFC 1035 §5.1 \DDD escape form).
func isDecimalTriplet(s string) bool {
	return s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

// Wrap implements Wrapper.
func (m *Validation) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		// Reject non-standard opcodes (RFC 1035 §4.1.1 — opcode field).
		if req := qctx.Req; req.Opcode != dns.OpcodeQuery {
			if log.IsDebug() {
				log.Debugf("QUERY: rejecting non-query opcode %d with NOTIMP", req.Opcode)
			}
			msg := handler.BuildResponseMsg(req)
			msg.Rcode = dns.RcodeNotImplemented
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		// Only a single question is handled anywhere downstream (Question[0]
		// indexing, SetReply echoing one question) — a multi-question query
		// could smuggle an invalid name or ANY/AXFR/IXFR type past this gate.
		if len(qctx.Req.Question) != 1 {
			if log.IsDebug() {
				log.Debugf("QUERY: rejecting multi-question query (%d questions) with FORMERR", len(qctx.Req.Question))
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeFormatError
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		qd := qctx.Req.Question[0]
		qname := qd.Header().Name
		qtype := dns.RRToType(qd)

		// Allow CHAOS class for ZJDNS introspection queries (stats, etc.).
		// Other non-IN classes are rejected per RFC 6895 §3.2.
		if qd.Header().Class != dns.ClassINET && qd.Header().Class != dns.ClassCHAOS {
			if log.IsDebug() {
				log.Debugf("QUERY: rejecting non-IN/CHAOS class %d for %s with REFUSED", qd.Header().Class, qname)
			}
			msg := handler.BuildResponseMsg(qctx.Req)
			msg.Rcode = dns.RcodeRefused
			qctx.Result = stats.ResultRejected
			qctx.Res = msg
			return nil
		}

		// Compare against the RFC 1035 wire-form limit (255 octets incl. the
		// root): the presentation length overcounts \DDD escapes and the
		// trailing dot, falsely rejecting valid max-length names, and
		// undercounts nothing — an invalid name with many labels passes a
		// presentation check while exceeding 255 wire octets.
		// NXNAME (128) is a Meta-TYPE signalling compact denial (RFC 9824
		// §3.5): a resolver MUST NOT forward or iterate it — rejected here.
		// ANY is deliberately NOT rejected: RFC 8482 minimal responses are
		// synthesized by the Any middleware (after zone rules run).
		wireLen := wireNameLength(qname)
		if wireLen >= 0 && wireLen <= maxWireNameLen &&
			qtype != dns.TypeNXNAME &&
			qtype != dns.TypeAXFR &&
			qtype != dns.TypeIXFR &&
			dnsutil.IsName(qname) {
			return next.ServeDNS(ctx, qctx)
		}

		// Build REFUSED response with EDE.  A name whose wire length is
		// invalid (a >63-byte label fails wireNameLength while passing the
		// presentation-form checks) is an invalid-domain rejection, not an
		// unsupported-qtype one.  wireLen is still in scope — no recompute.
		invalidName := len(qname) > config.MaxDomainLength || !dnsutil.IsName(qname) || wireLen < 0
		if log.IsDebug() {
			if invalidName {
				log.Debugf("QUERY: rejecting invalid domain %q (len=%d) with REFUSED", qname, len(qname))
			} else {
				log.Debugf("QUERY: rejecting unsupported query type %s for %s with REFUSED", dns.TypeToString[qtype], qname)
			}
		}
		msg := handler.BuildResponseMsg(qctx.Req)
		// RFC 9824 §3.5: NXNAME (Meta-TYPE 128) queries MUST be answered with
		// FORMERR; AXFR/IXFR remain REFUSED (transfer rejection).
		if qtype == dns.TypeNXNAME {
			msg.Rcode = dns.RcodeFormatError
		} else {
			msg.Rcode = dns.RcodeRefused
		}

		if len(qname) > config.MaxDomainLength || !dnsutil.IsName(qname) {
			// RFC 8914 §4.1: code 0 (Other) SHOULD carry ExtraText.
			qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorOther, ExtraText: "invalid domain name"}
		} else {
			// EDE 30 (Invalid Query Type, IANA registry) — the modern code for
			// unsupported qtypes; Cloudflare 1.1.1.1 uses it for the same case.
			qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorInvalidQueryType, ExtraText: ""}
		}
		qctx.Result = stats.ResultRejected
		qctx.Res = msg
		return nil
	})
}

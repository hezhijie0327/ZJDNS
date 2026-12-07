package middleware

import (
	"net/netip"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// RFC 6761 §6 special-use handling for the caching-server role.  Queries
// for the registry names never reach the upstream resolution path:
// localhost is answered with the protocol-defined loopback addresses
// (§6.3.4), and test. / invalid. / the private-address reverse zones get
// an immediate NXDOMAIN (§6.1.4, §6.2.4, §6.4.4) — the names can never
// resolve publicly, so forwarding only loads the root servers.  A matching
// zone rule (evaluated before this check) always wins: it is the RFC's
// "configuration option to enable upstream resolution" (§6.1.4/§6.2.4).
// The §6.5 example domains are deliberately absent — the RFC tells caching
// servers NOT to treat them as special.

// specialLoopback4 / specialLoopback6 are the §6.3 localhost answers.
var (
	specialLoopback4 = netip.MustParseAddr("127.0.0.1")
	specialLoopback6 = netip.MustParseAddr("::1")
)

// negativeSuffixes are the RFC 6761 suffixes answered with a local NXDOMAIN:
// the test and invalid registries (§6.2/§6.4) plus the private-address
// reverse-mapping zones (§6.1).
var negativeSuffixes = [...]string{
	"test.",
	"invalid.",
	"10.in-addr.arpa.",
	"16.172.in-addr.arpa.",
	"17.172.in-addr.arpa.",
	"18.172.in-addr.arpa.",
	"19.172.in-addr.arpa.",
	"20.172.in-addr.arpa.",
	"21.172.in-addr.arpa.",
	"22.172.in-addr.arpa.",
	"23.172.in-addr.arpa.",
	"24.172.in-addr.arpa.",
	"25.172.in-addr.arpa.",
	"26.172.in-addr.arpa.",
	"27.172.in-addr.arpa.",
	"28.172.in-addr.arpa.",
	"29.172.in-addr.arpa.",
	"30.172.in-addr.arpa.",
	"31.172.in-addr.arpa.",
	"168.192.in-addr.arpa.",
}

// answerSpecialDomain serves the RFC 6761 local answer for a special-use
// name and reports whether it did — the caller short-circuits on true.
// qname is canonical lowercase per the pipeline contract.
func answerSpecialDomain(qctx *handler.QueryContext) bool {
	qname := qctx.Qname
	if qname == "localhost." || strings.HasSuffix(qname, ".localhost.") {
		serveLoopback(qctx)
		return true
	}
	for i := range negativeSuffixes {
		// Label boundary: "contest." must not match the "test." registry —
		// the suffix has to be the whole name or start at a label dot.
		suffix := negativeSuffixes[i]
		if qname == suffix || strings.HasSuffix(qname, "."+suffix) {
			serveSpecialNegative(qctx)
			return true
		}
	}
	return false
}

// serveLoopback answers a localhost query: address types with the
// protocol-defined loopback addresses (AA set — the data is the server's
// own, RFC 9606 §3 style), every other type with an immediate negative
// response (§6.3.4).
func serveLoopback(qctx *handler.QueryContext) {
	response := handler.BuildResponseMsg(qctx.Req)
	response.Authoritative = true
	switch qctx.Qtype {
	case dns.TypeA:
		response.Answer = []dns.RR{&dns.A{
			Hdr:  dns.Header{Name: qctx.Qname, Class: dns.ClassINET, TTL: config.DefaultSpecialDomainTTL},
			Addr: specialLoopback4,
		}}
	case dns.TypeAAAA:
		response.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.Header{Name: qctx.Qname, Class: dns.ClassINET, TTL: config.DefaultSpecialDomainTTL},
			Addr: specialLoopback6,
		}}
	default:
		response.Rcode = uint16(dns.RcodeNameError) //nolint:gosec // G115: DNS rcode — protocol-bounded uint16
	}
	qctx.Result = "special"
	qctx.Res = response
	if log.IsDebug() {
		log.Debugf("ZONE: localhost special answer for %s %s (RFC 6761 §6.3)", qctx.Qname, dns.TypeToString[qctx.Qtype])
	}
}

// serveSpecialNegative answers a test./invalid./private-reverse query with
// an immediate NXDOMAIN (§6.1.4/§6.2.4/§6.4.4).
func serveSpecialNegative(qctx *handler.QueryContext) {
	response := handler.BuildResponseMsg(qctx.Req)
	response.Rcode = uint16(dns.RcodeNameError) //nolint:gosec // G115: DNS rcode — protocol-bounded uint16
	qctx.Result = "special"
	qctx.Res = response
	if log.IsDebug() {
		log.Debugf("ZONE: special-domain denial for %s %s | rcode=nxdomain (RFC 6761)", qctx.Qname, dns.TypeToString[qctx.Qtype])
	}
}

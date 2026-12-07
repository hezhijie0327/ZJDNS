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
//
// RFC 6303 extends the same treatment to the rest of the locally served
// zones (:: and ::1 reverse, ULA and link-local IPv6 reverse, 2001:db8
// reverse, 0/8, 127/8, 169.254/16 and TEST-NET IPv4 reverse, broadcast) —
// every one of them answers NXDOMAIN from public resolvers too, so the
// local denial replaces an upstream round trip with a faster identical
// answer.  RFC 7686 §2.4 (.onion — MUST NXDOMAIN) and RFC 8375 §4.4-B
// (home.arpa. — MUST NOT forward) complete the family.

// specialDenial is one locally-served denial zone.
type specialDenial struct {
	suffix string
	// dsWithDOForwards keeps a DS query with the DO bit flowing upstream:
	// its authoritative proof of nonexistence cannot be synthesized
	// locally (RFC 8375 §4.4-B for home.arpa.).
	dsWithDOForwards bool
}

// specialLoopback4 / specialLoopback6 are the §6.3 localhost answers.
var (
	specialLoopback4 = netip.MustParseAddr("127.0.0.1")
	specialLoopback6 = netip.MustParseAddr("::1")
)

// negativeSuffixes are the locally-served denial zones (RFC 6761 §6,
// RFC 6303 §4, RFC 7686 §2.4, RFC 8375): suffixes answered with a local
// NXDOMAIN.
var negativeSuffixes = [...]specialDenial{
	// RFC 6761: test (§6.2), invalid (§6.4), private-address reverse (§6.1).
	{"test.", false},
	{"invalid.", false},
	{"10.in-addr.arpa.", false},
	{"16.172.in-addr.arpa.", false},
	{"17.172.in-addr.arpa.", false},
	{"18.172.in-addr.arpa.", false},
	{"19.172.in-addr.arpa.", false},
	{"20.172.in-addr.arpa.", false},
	{"21.172.in-addr.arpa.", false},
	{"22.172.in-addr.arpa.", false},
	{"23.172.in-addr.arpa.", false},
	{"24.172.in-addr.arpa.", false},
	{"25.172.in-addr.arpa.", false},
	{"26.172.in-addr.arpa.", false},
	{"27.172.in-addr.arpa.", false},
	{"28.172.in-addr.arpa.", false},
	{"29.172.in-addr.arpa.", false},
	{"30.172.in-addr.arpa.", false},
	{"31.172.in-addr.arpa.", false},
	{"168.192.in-addr.arpa.", false},
	// RFC 6303 §4.2: 0/8, loopback, link-local, TEST-NETs, broadcast.
	{"0.in-addr.arpa.", false},
	{"127.in-addr.arpa.", false},
	{"254.169.in-addr.arpa.", false},
	{"2.0.192.in-addr.arpa.", false},
	{"100.51.198.in-addr.arpa.", false},
	{"113.0.203.in-addr.arpa.", false},
	{"255.255.255.255.in-addr.arpa.", false},
	// RFC 6303 §4.3-4.6: :: and ::1 reverse, ULA, link-local, documentation.
	{"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", false},
	{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", false},
	{"d.f.ip6.arpa.", false},
	{"8.e.f.ip6.arpa.", false},
	{"9.e.f.ip6.arpa.", false},
	{"a.e.f.ip6.arpa.", false},
	{"b.e.f.ip6.arpa.", false},
	{"8.b.d.0.1.0.0.2.ip6.arpa.", false},
	// RFC 7686 §2.4: onion — caching servers MUST generate NXDOMAIN.
	{"onion.", false},
	// RFC 8375 §4.4-B: home.arpa. MUST NOT be forwarded; the DS+DO query
	// still travels for the authoritative denial proof.
	{"home.arpa.", true},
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
		d := negativeSuffixes[i]
		if qname != d.suffix && !strings.HasSuffix(qname, "."+d.suffix) {
			continue
		}
		if d.dsWithDOForwards && qctx.Qtype == dns.TypeDS && qctx.ClientRequestedDNSSEC {
			continue // RFC 8375 §4.4-B: the proof must come from the parent
		}
		serveSpecialNegative(qctx)
		return true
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

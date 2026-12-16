package middleware

import (
	"context"
	"net/netip"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/stats"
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

// Special is the standalone special-use middleware: it serves the RFC 6761
// §6 registry answers locally and delegates everything else.  It sits
// outside Any (a special name never reaches the ANY short-circuit) and
// inside Zone (an operator zone rule for a registry name outranks the
// registry default — the RFC's "configuration option to enable upstream
// resolution", §6.1.4/§6.2.4).  Always wired: the registry handling is
// RFC-mandated resolver behaviour, not operator configuration.
type Special struct{}

// specialDenial is one locally-served denial zone.
type specialDenial struct {
	suffix string
	// dsWithDOForwards keeps a DS query with the DO bit flowing upstream:
	// its authoritative proof of nonexistence cannot be synthesized
	// locally (RFC 8375 §4.4-B for home.arpa.).
	dsWithDOForwards bool
}

// specialSOATTL is the SOA TTL and negative-cache TTL of the denial SOA —
// the RFC 6303 §3 example values (3h).
const specialSOATTL = 10800

// specialLoopback4 / specialLoopback6 are the §6.3 localhost answers.
var (
	specialLoopback4 = netip.MustParseAddr("127.0.0.1")
	specialLoopback6 = netip.MustParseAddr("::1")
)

// specialSOAs holds one RFC 6303 §3 SOA per denial zone, built once at
// init: `@ 10800 IN SOA @ nobody.invalid. 1 3600 1200 604800 10800` with
// the zone apex as owner.  The SOA is what makes the local NXDOMAIN
// negatively cacheable downstream (RFC 2308 §2.1.1/§3).
var specialSOAs = func() map[string]dns.SOA {
	out := make(map[string]dns.SOA, len(negativeSuffixes))
	for _, d := range negativeSuffixes {
		out[d.suffix] = dns.SOA{
			Hdr:     dns.Header{Name: d.suffix, Class: dns.ClassINET, TTL: specialSOATTL},
			Ns:      d.suffix,
			Mbox:    "nobody.invalid.",
			Serial:  1,
			Refresh: 3600,
			Retry:   1200,
			Expire:  604800,
			Minttl:  specialSOATTL,
		}
	}
	return out
}()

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

// specialByLastLabel indexes the denial zones by the final label of their
// suffix — "a.test." ends in "test" while "contest." ends in "contest", so
// the label decides which of the ~40 suffix scans can match at all.  A
// non-special name (the overwhelming majority) pays one map lookup instead
// of the full scan on the always-on hot path.
var specialByLastLabel = func() map[string][]int {
	index := make(map[string][]int, len(negativeSuffixes))
	for i, d := range negativeSuffixes {
		name := d.suffix[:len(d.suffix)-1] // strip the trailing root dot
		label := name[strings.LastIndexByte(name, '.')+1:]
		index[label] = append(index[label], i)
	}
	return index
}()

// Wrap implements Wrapper.
func (m *Special) Wrap(next handler.QueryHandler) handler.QueryHandler {
	return handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		// IN class only: the special-use registries name IN-class data, and
		// a CHAOS query no zone rule answered is refused by the terminal —
		// it must not receive IN-class records in answer to a CHAOS question.
		if qctx.Qclass == dns.ClassINET && answerSpecialDomain(qctx) {
			return nil
		}
		return next.ServeDNS(ctx, qctx)
	})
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
	// Strip the trailing root dot and take the last label — the denial-zone
	// candidates whose suffix can possibly match.
	base := qname[:len(qname)-1]
	for _, i := range specialByLastLabel[base[strings.LastIndexByte(base, '.')+1:]] {
		d := negativeSuffixes[i]
		// Label boundary: "contest." must not match the "test." registry —
		// the suffix has to be the whole name or start at a label dot.
		if qname != d.suffix && !strings.HasSuffix(qname, "."+d.suffix) {
			continue
		}
		if d.dsWithDOForwards && qctx.Qtype == dns.TypeDS && qctx.ClientRequestedDNSSEC {
			continue // RFC 8375 §4.4-B: the proof must come from the parent
		}
		serveSpecialNegative(qctx, d.suffix)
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
	qctx.Result = stats.ResultSpecial
	qctx.Res = response
	if log.IsDebug() {
		log.Debugf("ZONE: localhost special answer for %s %s (RFC 6761 §6.3)", qctx.Qname, dns.TypeToString[qctx.Qtype])
	}
}

// serveSpecialNegative answers a test./invalid./private-reverse query with
// an immediate authoritative NXDOMAIN carrying the zone SOA (§6.1.4/§6.2.4/
// §6.4.4; RFC 6303 §3 — the SOA is what makes the denial negatively
// cacheable per RFC 2308 §2.1.1/§3).
func serveSpecialNegative(qctx *handler.QueryContext, zone string) {
	response := handler.BuildResponseMsg(qctx.Req)
	response.Rcode = uint16(dns.RcodeNameError) //nolint:gosec // G115: DNS rcode — protocol-bounded uint16
	response.Authoritative = true
	// Fresh copy per response: the shared init-time value must never become
	// a mutable RR racing across concurrent responses.
	if soa, ok := specialSOAs[zone]; ok {
		response.Ns = []dns.RR{&soa}
	}
	qctx.Result = stats.ResultSpecial
	qctx.Res = response
	if log.IsDebug() {
		log.Debugf("ZONE: special-domain denial for %s %s | rcode=nxdomain (RFC 6761)", qctx.Qname, dns.TypeToString[qctx.Qtype])
	}
}

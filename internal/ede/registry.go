// Package ede is the single registry of every RFC 8914 Extended DNS Error
// info code ZJDNS emits.  The RFC 9606 RESINFO "exterr" advertisement
// (config/resinfo.go) derives from Emissions, so registering a code here is
// the only act needed for the resolver to advertise it — and
// registry_test.go AST-scans production sources, so a code emitted anywhere
// without a registry entry (or registered but never emitted) fails tests.
// Emissions routed through variable indirection (InfoCode: someVar) escape
// the scan — emit through an identifier.
package ede

import (
	"strconv"
	"strings"

	"codeberg.org/miekg/dns"
)

// Emission is one RFC 8914 EDE info code ZJDNS emits.
type Emission struct {
	// Name is the identifier emission sites reference — the dns fork's
	// constant (dns.ExtendedErrorX) or a ZJDNS-private constant name.  The
	// scan test matches identifiers, not values.
	Name string
	// Code is the wire info-code.
	Code uint16
	// Desc says when ZJDNS emits it — the registry doubles as the EDE
	// management/explanation table (docs, diagnostics, future surfaces).
	// Deliberately NOT a file:line site: emission sites move, the scan
	// test is the enforcement.
	Desc string
}

// ZJDNS private-use marks (RFC 8914 §5.2 reserves 65280–65535 for private
// use) — the canonical definitions; edns.EDEZJDNSFallback and
// dnssec.EDEZJDNSValidationLimit alias them under their public names.
const (
	FallbackMark    uint16 = 65280
	ValidationLimit uint16 = 65281
)

// Emissions lists every EDE info code ZJDNS emits, ascending by code —
// the order is the advertised exterr order, kept stable.
var Emissions = []Emission{
	{
		Name: "ExtendedErrorOther", Code: dns.ExtendedErrorOther,
		Desc: "invalid domain name (Validation); ECS echo mismatch (cache-write refusal)",
	},
	{
		Name: "ExtendedErrorUnsupportedDNSKEYAlgorithm", Code: dns.ExtendedErrorUnsupportedDNSKEYAlgorithm,
		Desc: "RRSIG/DNSKEY algorithm the validator cannot verify",
	},
	{
		Name: "ExtendedErrorUnsupportedDSDigestType", Code: dns.ExtendedErrorUnsupportedDSDigestType,
		Desc: "no supported DS digest type at the delegation",
	},
	{
		Name: "ExtendedErrorStaleAnswer", Code: dns.ExtendedErrorStaleAnswer,
		Desc: "expired cache entry served stale while the refresh runs",
	},
	{
		Name: "ExtendedErrorDNSBogus", Code: dns.ExtendedErrorDNSBogus,
		Desc: "cryptographic DNSSEC validation failed — the default verdict",
	},
	{
		Name: "ExtendedErrorSignatureExpired", Code: dns.ExtendedErrorSignatureExpired,
		Desc: "RRSIG validity window already ended",
	},
	{
		Name: "ExtendedErrorSignatureNotYetValid", Code: dns.ExtendedErrorSignatureNotYetValid,
		Desc: "RRSIG inception is in the future",
	},
	{
		Name: "ExtendedErrorDNSKEYMissing", Code: dns.ExtendedErrorDNSKEYMissing,
		Desc: "no DNSKEY for the zone, no SEP matching the DS, or no trust anchor",
	},
	{
		Name: "ExtendedErrorRRSIGsMissing", Code: dns.ExtendedErrorRRSIGsMissing,
		Desc: "signed zone answered without RRSIGs (signature-stripping upstream)",
	},
	{
		Name: "ExtendedErrorNoZoneKeyBitSet", Code: dns.ExtendedErrorNoZoneKeyBitSet,
		Desc: "DNSKEY selected for validation lacks the Zone Key flag",
	},
	{
		Name: "ExtendedErrorNSECMissing", Code: dns.ExtendedErrorNSECMissing,
		Desc: "no valid NSEC/NSEC3 denial-of-existence proof",
	},
	{
		Name: "ExtendedErrorBlocked", Code: dns.ExtendedErrorBlocked,
		Desc: "zone rule or cache-write gate blocked the query",
	},
	{
		Name: "ExtendedErrorProhibited", Code: dns.ExtendedErrorProhibited,
		Desc: "ACL refusal; non-IN class outside zone rules",
	},
	{
		Name: "ExtendedErrorNoReachableAuthority", Code: dns.ExtendedErrorNoReachableAuthority,
		Desc: "lame delegation — no reachable authority",
	},
	{
		Name: "ExtendedErrorNetworkError", Code: dns.ExtendedErrorNetworkError,
		Desc: "upstream unreachable or silent — the SERVFAIL default",
	},
	{
		Name: "ExtendedErrorTooEarly", Code: dns.ExtendedErrorTooEarly,
		Desc: "DoQ 0-RTT early data refused",
	},
	{
		Name: "ExtendedErrorUnsupportedNSEC3IterValue", Code: dns.ExtendedErrorUnsupportedNSEC3IterValue,
		Desc: "NSEC3 iteration count above the validator cap (RFC 9276 §3.2)",
	},
	{
		Name: "ExtendedErrorInvalidQueryType", Code: dns.ExtendedErrorInvalidQueryType,
		Desc: "query type rejected at Validation",
	},
	{
		Name: "EDEZJDNSFallback", Code: FallbackMark,
		Desc: "response served from a fallback upstream — cascaded instances must not cache (private use)",
	},
	{
		Name: "EDEZJDNSValidationLimit", Code: ValidationLimit,
		Desc: "validator work budget, deadline or lookup unavailability — never a data verdict (private use)",
	},
}

// descByCode indexes Emissions by info code.
var descByCode = func() map[uint16]string {
	m := make(map[uint16]string, len(Emissions))
	for _, e := range Emissions {
		m[e.Code] = e.Desc
	}
	return m
}()

// Exterr renders the RFC 9606 §5 exterr value: every registered code, in
// registry order, comma-separated.
func Exterr() string {
	var b strings.Builder
	for i, e := range Emissions {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatUint(uint64(e.Code), 10))
	}
	return b.String()
}

// Desc returns the registry description for a code ZJDNS emits — "" when
// the code is not registered.  It is the centrally managed explanation
// copy: response surfaces (the JSON API's Comment field) use it only as
// the fallback when the option's own ExtraText is empty — per-query
// context always outranks the static explanation.  The DNS wire never
// carries it: ExtraText stays per-query context there (RFC 8914 §2).
func Desc(code uint16) string {
	return descByCode[code]
}

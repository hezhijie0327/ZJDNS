package config

import (
	"net/url"
	"strings"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// wildcardResolverARPA is the wildcard zone rule matching every subdomain of
// the RFC 9462 §6.1 special-use name.
const wildcardResolverARPA = "*.resolver.arpa"

// resinfoKeys builds the RFC 9606 §5 key/value pairs this resolver advertises.
// Each key/value pair is one TXT character-string (RFC 6763 §6.3 format).
func resinfoKeys(cfg *ServerConfig) []string {
	// qnamemin: QNAME minimisation is always active (RFC 9156) — the key is
	// a boolean attribute (no '=' per RFC 6763 §6.4).
	keys := []string{"qnamemin"}

	// exterr: the EDE codes ZJDNS can actually return (RFC 9606 §5) —
	// derived from every ExtendedError* emission site across the middleware
	// chain, the DNSSEC validator and the protocol listeners: Other(0),
	// UnsupportedDNSKEYAlgorithm(1), UnsupportedDSDigestType(2),
	// StaleAnswer(3), DNSBogus(6), SignatureExpired(7),
	// SignatureNotYetValid(8), DNSKEYMissing(9), RRSIGsMissing(10),
	// NoZoneKeyBitSet(11), NSECMissing(12), Blocked(15), Prohibited(18),
	// NoReachableAuthority(22), NetworkError(23), TooEarly(26, DoQ
	// early-data refusal), UnsupportedNSEC3IterValue(27, RFC 9276 §3.2),
	// InvalidQueryType(30), plus the two ZJDNS-private marks: the fallback
	// mark 65280 cascaded instances consume and the validation-limit 65281
	// (dnssec.ErrorToEDE).  ForgedAnswer(4) is deliberately absent:
	// zone-rule blocks emit Blocked(15) — the list must not advertise codes
	// the codebase never emits.
	keys = append(keys, "exterr=0,1,2,3,6,7,8,9,10,11,12,15,18,22,23,26,27,30,65280,65281")

	if cfg != nil && cfg.Server.Features.DDR.InfoURL != "" {
		// RFC 9606 §5 requires an https:// URI; RFC 6763 §6.1 caps a TXT
		// character-string at 255 bytes — reject instead of advertising a
		// broken key.
		u, err := url.Parse(cfg.Server.Features.DDR.InfoURL)
		if err == nil && u.Scheme == "https" && len(cfg.Server.Features.DDR.InfoURL) <= 255 {
			keys = append(keys, "infourl="+cfg.Server.Features.DDR.InfoURL)
		} else {
			log.Warnf("CONFIG: DDR info_url %q ignored — must be an https:// URL under 255 bytes (RFC 9606 §5, RFC 6763 §6.1)", cfg.Server.Features.DDR.InfoURL)
		}
	}
	return keys
}

// addResolverInfoRecords publishes RFC 9606 RESINFO records for resolver.arpa
// and the DDR authentication domain.  RESINFO is part of the DDR ecosystem —
// clients discover the resolver via DDR (RFC 9462) and then query its
// capabilities — so it is published whenever DDR is enabled (and only then).
// RESINFO is a property of the resolver, answered authoritatively from the
// zone rules — never resolved recursively (RFC 9606 §3).
//
// With the feature DISABLED the resolver.arpa special-use still applies
// (RFC 9462 §6.1: a forwarder SHOULD NOT forward resolver.arpa queries —
// or any subdomains — upstream): records-less rules serve authoritative
// NODATA for the exact name and every descendant instead of forwarding the
// SUDN.  With the feature enabled the RESINFO rules own the exact names and
// the same descendant wildcard still keeps every subdomain local (§6.1 binds
// the forwarder regardless of whether it advertises DDR).
//
// Operator rules always win: an existing rule for the exact name or the
// descendant wildcard suppresses the matching injection.
//
// The content is static (qnamemin + exterr + optional infourl), following the
// same ZoneRule injection pattern as addChaosRecord/addDDRRecords.
func addResolverInfoRecords(cfg *ServerConfig, ddr bool) {
	if !ddr {
		if hasZoneRule(cfg, "resolver.arpa") || hasZoneRule(cfg, wildcardResolverARPA) {
			return
		}
		// RFC 9462 §6.1: the exact name and ALL subdomains are answered
		// locally — records-less Rcode=0 rules are authoritative NODATA
		// (see loadInline's sentinel entries).
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: "resolver.arpa"}, ZoneRule{Name: wildcardResolverARPA})
		return
	}

	names := []string{"resolver.arpa"}
	if cfg.Server.Certificate.Domain != "" {
		names = append(names, cfg.Server.Certificate.Domain)
	}

	// The guard must be evaluated BEFORE the loop appends the RESINFO rule,
	// or it is always false and the sentinel never loads.
	hadExactRule := hasZoneRule(cfg, "resolver.arpa")

	keys := resinfoKeys(cfg)
	content := make([]string, 0, len(keys))
	for _, k := range keys {
		content = append(content, quoteTXT(k))
	}

	for _, name := range names {
		if hasZoneRule(cfg, name) {
			continue
		}
		cfg.Zone = append(cfg.Zone, ZoneRule{
			Name: name,
			Answer: []ZoneRecord{{
				Type:    dns.TypeRESINFO,
				Class:   dns.ClassINET,
				TTL:     DefaultRESINFOTTL,
				Content: strings.Join(content, " "),
			}},
		})
	}
	// Records-less sentinels: RESINFO answers its own qtype; every other
	// qtype on the exact name and every subdomain is an authoritative local
	// NODATA (RFC 9462 §6.1 — never forwarded upstream).
	if !hadExactRule {
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: "resolver.arpa"})
	}
	if !hasZoneRule(cfg, wildcardResolverARPA) {
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: wildcardResolverARPA})
	}
}

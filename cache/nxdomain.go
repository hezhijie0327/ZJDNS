// RFC 8020 NXDOMAIN cut: a cached NXDOMAIN for a name denies its whole
// subtree.  The index is an exact-name set (RFC 8020 App. A: the SOA owner
// cannot locate the cut — only the denied name itself is known), probed by
// walking the query name's ancestors with zero-alloc label stripping.
//
// CNAME chains are excluded at record time: per RFC 6604 the NXDOMAIN of a
// chain belongs to its final target, so a chain response under the ORIGINAL
// qname (which exists — it resolved into the chain) must never cut that
// name's subtree.
package cache

import (
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
)

// nxEntry is one cached denied name: the RFC 2308 negative expiry, the zone
// SOA the synthesized descendant responses lead with, and — when the
// NXDOMAIN came from a validated response of a signed zone — the denial
// proof (RFC 8020 §2: the ancestor's NSEC/NSEC3 records prove the
// descendant's non-existence and MUST be returned to DO=1 clients).
type nxEntry struct {
	exp       int64    // log.NowUnix() expiry
	soa       dns.RR   // nil = SOA-less denied ancestor (unreachable via Set today)
	proof     []dns.RR // NSEC/NSEC3 + their RRSIGs, from a validated response
	validated bool     // the proof records are signature-verified
}

// NegativeAncestry is one RFC 8020 NXDOMAIN cut lookup result: the denied
// ancestor's SOA, its denial proof (empty for unsigned negatives), the
// remaining negative TTL and whether the proof is signature-validated
// (drives the AD assertion on synthesized descendant responses).
type NegativeAncestry struct {
	SOA       dns.RR
	Proof     []dns.RR
	TTL       int
	Validated bool
}

// maxNXProofRecords bounds one nxEntry's denial proof — a negative
// response's NSEC/NSEC3 section (plus the covering RRSIGs) is a handful of
// records in practice; the cap keeps a hostile authority from bloating the
// cut index.
const maxNXProofRecords = 16

// nxNames indexes every cached NXDOMAIN name (IN class, pure negatives —
// never CNAME-chain responses).  Bounded by DefaultMaxNXDOMAINEntries.
func (s *Cache) initNXDOMAINNames() {
	s.nxNames = lrumap.NewSharded[string, nxEntry](config.DefaultMaxNXDOMAINEntries)
}

// indexNXDOMAIN records one denied name — called from Set for pure negative
// answers only (rcode NXDOMAIN, no CNAME chain, cacheable per RFC 2308).
// A validated response's NSEC/NSEC3 (+ covering RRSIGs) records are cloned
// into the entry as the descendant-query denial proof (RFC 8020 §2).
func (s *Cache) indexNXDOMAIN(qname string, ttl int, authority []dns.RR, now int64, validated bool) {
	e := nxEntry{exp: now + int64(ttl)}
	if soa := firstSOA(authority); soa != nil {
		e.soa = soa.Clone()
	}
	if validated {
		e.proof = cloneDenialProof(authority)
		e.validated = len(e.proof) > 0
	}
	s.nxNames.Set(qname, e)
}

// cloneDenialProof extracts the NSEC/NSEC3 records and the RRSIGs covering
// them from a negative response's authority section — the RFC 8020 §2 proof
// that authenticates non-existence for descendant queries from DO=1
// clients.  Returns nil for an unsigned negative.
func cloneDenialProof(authority []dns.RR) []dns.RR {
	var proof []dns.RR
	for _, rr := range authority {
		if rr == nil {
			continue
		}
		switch r := rr.(type) {
		case *dns.NSEC:
			if len(proof) >= maxNXProofRecords {
				return proof
			}
			proof = append(proof, r.Clone())
		case *dns.NSEC3:
			if len(proof) >= maxNXProofRecords {
				return proof
			}
			proof = append(proof, r.Clone())
		case *dns.RRSIG:
			if r.TypeCovered != dns.TypeNSEC && r.TypeCovered != dns.TypeNSEC3 {
				continue
			}
			if len(proof) >= maxNXProofRecords {
				return proof
			}
			proof = append(proof, r.Clone())
		}
	}
	return proof
}

// cloneProofForServe copies the cached denial proof for hand-out.  The serve
// path's TTL-cap pass rewrites RRSIG headers in place, so the cached records
// must stay isolated from every caller — a shared record would race
// concurrent descendant queries and permanently ratchet the cached proof's
// TTLs down (nsec.go's index/synthesis cloning discipline, applied to the
// RFC 8020 cut too).  The nil case stays nil (zero-alloc on the probe path —
// only a hit clones).
func cloneProofForServe(proof []dns.RR) []dns.RR {
	if len(proof) == 0 {
		return nil
	}
	out := make([]dns.RR, len(proof))
	for i, rr := range proof {
		out[i] = rr.Clone()
	}
	return out
}

// NegativeAncestor walks qname's ancestors (excluding qname itself — exact
// negatives are served by the plain cache) and returns the closest cached
// NXDOMAIN (RFC 8020 §2: the subtree below a denied name is unreachable).
// ok=false means no ancestor cut — resolve normally.
func (s *Cache) NegativeAncestor(qname string) (NegativeAncestry, bool) {
	now := log.NowUnix()
	name := qname
	for {
		idx := strings.IndexByte(name, '.')
		if idx < 0 || idx == len(name)-1 {
			return NegativeAncestry{}, false // walked past "com."-style last ancestor
		}
		name = name[idx+1:]
		e, found := s.nxNames.Get(name)
		if !found || e.exp <= now {
			continue
		}
		anc := NegativeAncestry{
			TTL:       int(e.exp - now),
			Proof:     cloneProofForServe(e.proof),
			Validated: e.validated,
		}
		if e.soa == nil {
			// SOA-less denied ancestor.  Unreachable via Set today (Set never
			// caches a negative without an SOA — cacheTTL returns 0), kept for
			// any future RFC 9520-style relaxation: callers MUST guard a nil
			// SOA before dereferencing (see the synthesizeNegative guard in
			// server/handler/middleware/cache_lookup.go).
			return anc, true
		}
		anc.SOA = e.soa.Clone()
		return anc, true
	}
}

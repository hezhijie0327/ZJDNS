// The NSEC3 (RFC 5155) half of the denial index: hashed owner names, the
// opt-out flag, and the closest-encloser proof synthesis.

package cache

import (
	"slices"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// nsec3Params captures the hash parameters shared by every NSEC3 record of a
// zone (RFC 5155 §7.2 — records with differing parameters never mix).
type nsec3Params struct {
	hash       uint8
	iterations uint16
	salt       string
}

// nsec3OptOutFlag is RFC 5155 §6.1 bit 0x01 of the NSEC3 flags field.
const nsec3OptOutFlag = 0x01

// buildNSEC3Range pairs one verified NSEC3 with its RRSIGs, rejecting records
// with unsupported or over-capped hash parameters (they can never be queried
// back — hashing with different parameters cannot match the zone's owners).
func buildNSEC3Range(n *dns.NSEC3, soa *dns.SOA, authority []dns.RR, now int64, negTTL int) (*nsecRange, nsec3Params) {
	params := nsec3Params{hash: n.Hash, iterations: n.Iterations, salt: n.Salt}
	if n.Hash != dns.SHA1 || n.Iterations > config.DefaultMaxNSEC3Iterations {
		return nil, params
	}
	rrset, ttl := pairedRRset(n, authority, dns.TypeNSEC3, now, negTTL)
	if len(rrset) < 2 || ttl <= 0 { // no RRSIGs — see buildNSECRange
		return nil, params
	}
	var soaClone dns.RR
	if soa != nil {
		soaClone = soa.Clone()
	}
	return &nsecRange{
		owner:  zdnsutil.NSEC3HashLabel(n.Header().Name),
		next:   strings.ToLower(n.NextDomain),
		soa:    soaClone,
		rrset:  rrset,
		ts:     now,
		ttl:    ttl,
		optOut: n.Flags&nsec3OptOutFlag != 0,
	}, params
}

// newBoundedNSEC3Hasher returns a memoized NSEC3 hash function capped at
// DefaultAggressiveNSEC3MaxHashes evaluations to bound CPU on deep queries.
func newBoundedNSEC3Hasher(params nsec3Params) func(string) string {
	remaining := config.DefaultAggressiveNSEC3MaxHashes
	memo := make(map[string]string)
	return func(name string) string {
		if params.hash != dns.SHA1 || params.iterations > config.DefaultMaxNSEC3Iterations {
			return ""
		}
		canon := dnsutil.Canonical(name)
		if h, ok := memo[canon]; ok {
			return h
		}
		if remaining <= 0 {
			return ""
		}
		remaining--
		h := strings.ToLower(dnsutil.NSEC3Name(canon, params.salt, params.iterations))
		memo[canon] = h
		return h
	}
}

// synthesizeNSEC3 classifies qname against the zone's cached NSEC3 table:
// an exact hash match yields NODATA (RFC 5155 §8.5), and a full
// closest-encloser proof — next-closer cover plus wildcard cover, all in
// non-Opt-Out space (RFC 8198 §5.2) — yields NXDOMAIN (RFC 5155 §8.4).
func synthesizeNSEC3(ranges []*nsecRange, params nsec3Params, qname string, qtype uint16, now int64) ([]*nsecRange, bool) {
	hashName := newBoundedNSEC3Hasher(params)

	// RFC 5155 §8.5: exact match on H(qname).
	h := hashName(qname)
	if h == "" {
		return nil, false
	}
	if i, ok := nsec3ExactIndex(ranges, h); ok {
		r := ranges[i]
		if r.optOut {
			return nil, false // Opt-Out space proves nothing (RFC 8198 §5.2)
		}
		nsec3, _ := r.rrset[0].(*dns.NSEC3)
		if nsec3 == nil {
			return nil, false
		}
		hasSOA := slices.Contains(nsec3.TypeBitMap, dns.TypeSOA)
		// RFC 6840 §4.1: a child apex NSEC3 (SOA set) never proves absence of
		// DS in the parent zone (except at root ".").
		if qtype == dns.TypeDS && hasSOA && qname != "." {
			return nil, false
		}
		// RFC 6840 §4.1: a delegation point's NSEC3 (NS set, SOA absent)
		// proves no DS at the cut — not the child zone's types at this name.
		if slices.Contains(nsec3.TypeBitMap, dns.TypeNS) && !hasSOA {
			if qtype == dns.TypeDS && !slices.Contains(nsec3.TypeBitMap, dns.TypeDS) {
				return []*nsecRange{r}, true
			}
			return nil, false
		}
		// NODATA for qtype ANY would assert the name carries no data at all —
		// the bitmap proves the opposite whenever it lists anything.
		if qtype == dns.TypeANY {
			return nil, false
		}
		if slices.Contains(nsec3.TypeBitMap, dns.TypeCNAME) || slices.Contains(nsec3.TypeBitMap, qtype) {
			return nil, false
		}
		return []*nsecRange{r}, true
	}

	// RFC 5155 §8.3/§8.4: closest-encloser walk.
	ce, ceRec, cover, ok := nsec3ClosestEncloser(ranges, hashName, qname, now)
	if !ok {
		return nil, false
	}
	// RFC 5155 §8.4 step 2: the wildcard at the closest encloser must be
	// covered too — otherwise it might exist and match.
	wh := hashName(nsecWildcardAt(ce))
	if wh == "" {
		return nil, false
	}
	wc := nsec3Covering(ranges, wh)
	if wc == nil || wc.optOut || cover.optOut {
		return nil, false
	}
	return dedupRanges(ceRec, cover, wc), false
}

// nsec3ClosestEncloser implements the RFC 5155 §8.3 closest-encloser walk over
// the cached table: it returns the closest encloser (the longest ancestor of
// qname with a live exact NSEC3), that matched record, and the live interval
// covering the "next closer" name toward qname. An expired exact match, a
// DNAME-bearing encloser, or a delegation encloser (NS && !SOA) aborts
// synthesis immediately and falls back to normal resolution (RFC 6840 §4.1).
func nsec3ClosestEncloser(ranges []*nsecRange, hashName func(string) string, qname string, now int64) (ce string, ceRec, nextCloserCover *nsecRange, ok bool) {
	sname := qname
	var covered *nsecRange
	for {
		hs := hashName(sname)
		if hs == "" {
			return "", nil, nil, false
		}
		if i, exact := nsec3ExactIndex(ranges, hs); exact {
			r := ranges[i]
			if r.ttl-int(now-r.ts) <= 0 {
				return "", nil, nil, false // stale exact ancestor — never climb past it
			}
			if covered == nil {
				return "", nil, nil, false // match without prior cover — incomplete proof (§8.3)
			}
			if nsec3, _ := r.rrset[0].(*dns.NSEC3); nsec3 != nil {
				if slices.Contains(nsec3.TypeBitMap, dns.TypeDNAME) {
					return "", nil, nil, false // RFC 6840 §4.1: DNAME occludes subtree
				}
				if slices.Contains(nsec3.TypeBitMap, dns.TypeNS) && !slices.Contains(nsec3.TypeBitMap, dns.TypeSOA) {
					return "", nil, nil, false // RFC 6840 §4.1: delegation cut occludes subtree
				}
			}
			return sname, r, covered, true
		}
		covered = nsec3Covering(ranges, hs)
		if covered != nil && covered.ttl-int(now-covered.ts) <= 0 {
			covered = nil
		}
		idx := strings.IndexByte(sname, '.')
		if idx < 0 || idx == len(sname)-1 {
			return "", nil, nil, false
		}
		sname = sname[idx+1:]
	}
}

// nsec3ExactIndex binary-searches the hash-sorted table for an owner equal to
// h, also returning the insertion point for the covering search.
func nsec3ExactIndex(ranges []*nsecRange, h string) (int, bool) {
	return slices.BinarySearchFunc(ranges, h, func(r *nsecRange, hash string) int {
		return strings.Compare(r.owner, hash)
	})
}

// nsec3Covering returns the interval whose (owner, next) hash range contains
// h, or nil.  NSEC3 intervals live on a mod-2^160 ring: a wrap-around
// interval (next ≤ owner) covers h > owner as well as h < next.
func nsec3Covering(ranges []*nsecRange, h string) *nsecRange {
	if len(ranges) == 0 {
		return nil
	}
	i, _ := nsec3ExactIndex(ranges, h)
	if i > 0 {
		r := ranges[i-1] // owner < h by insertion order
		if h < r.next || r.next <= r.owner {
			return r
		}
	}
	// Head leg of a wrap-around interval: h sorts before every owner but is
	// still inside [0, next) of the last interval.
	if h < ranges[0].owner {
		last := ranges[len(ranges)-1]
		if last.next <= last.owner && h < last.next {
			return last
		}
	}
	return nil
}

// The RFC 8198 §5.3 wildcard cache: validated wildcard expansions keyed by the
// literal "*." name, so a later query under the same wildcard is synthesized
// from the index instead of being resolved again.

package cache

import (
	"maps"
	"slices"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// wildcardZoneKey scopes one wildcard table to its apex and class — wildcard
// expansions are interval-kind agnostic (NSEC and NSEC3 zones share the
// literal "*.example.org." naming).
type wildcardZoneKey struct {
	apex  string
	class uint16
}

// wildcardTable caches validated wildcard-expanded RRsets (RFC 8198 §5.3),
// keyed by the literal wildcard name ("*.example.org.") and qtype, so a later
// query for any other name the cached NSEC ranges deny can be synthesized
// from the cache-deduced wildcard.
type wildcardTable map[wildcardKey]*wildcardEntry

// wildcardKey identifies one cached wildcard-expanded RRset.
type wildcardKey struct {
	name  string // canonical wildcard owner ("*.example.org.")
	qtype uint16
}

// wildcardEntry is one cached wildcard expansion: rrset holds the expanded
// records + their RRSIGs exactly as the authority emitted them (owners still
// carry the previously-expanded name — rewritten at synthesis time).
type wildcardEntry struct {
	rrset []dns.RR
	ts    int64
	ttl   int
}

// keyedWildcard pairs a wildcard cache key with its entry (index build helper).
type keyedWildcard struct {
	apex string
	key  wildcardKey
	e    *wildcardEntry
}

// wildcardRRGroup identifies one owner+type RRset inside an answer section.
type wildcardRRGroup struct {
	owner string
	qtype uint16
}

// SynthesizeWildcard answers a query from the cache-deduced wildcard
// (RFC 8198 §5.3): the cached NSEC/NSEC3 ranges must prove that qname itself
// does not exist (RFC 4035 §5.4 covering / RFC 5155 §8.8 next-closer cover),
// and a previously seen wildcard expansion for "*.closest-encloser" must carry
// qtype (positive, records rewritten to qname per RFC 4035 §5.3.2) — or the
// wildcard's own denial records must prove qtype absent (NODATA, RFC 5155
// §8.7 / RFC 4035 §5.4 bitmap).  ok=false means fall back to resolution.
func (s *Cache) SynthesizeWildcard(qname string, qtype, qclass uint16) (answer, authority []dns.RR, ok bool) {
	// DS lives on the parent side and is never synthesized from a wildcard
	// (RFC 4035 §5.2 / RFC 4592); ANY and RRSIG queries must resolve normally.
	if qtype == dns.TypeDS || qtype == dns.TypeANY || qtype == dns.TypeRRSIG {
		return nil, nil, false
	}
	qname = dnsutil.Canonical(qname)
	zone := s.nsecZoneFor(qname, qtype, qclass)
	if zone == nil {
		return nil, nil, false
	}
	now := log.NowUnix()
	if zone.key.nsec3 {
		return s.synthesizeWildcardNSEC3(qclass, zone, qname, qtype, now)
	}
	return s.synthesizeWildcardNSEC(qclass, zone, qname, qtype, now)
}

// synthesizeWildcardNSEC synthesizes from the cache-deduced wildcard of an
// NSEC zone: the covering interval proves qname nonexistent, the wildcard
// table carries the expansion (positive), or the exact NSEC at "*.CE" proves
// qtype absent (NODATA).
func (s *Cache) synthesizeWildcardNSEC(qclass uint16, zone *nsecZone, qname string, qtype uint16, now int64) (answer, authority []dns.RR, ok bool) {
	ranges := zone.ranges
	if _, exists := nsecExactIndex(ranges, qname); exists {
		return nil, nil, false // the name exists — no wildcard applies
	}
	var covering *nsecRange
	for _, i := range []int{nsecCoveringIndex(ranges, qname), len(ranges) - 1} {
		if i < 0 || i >= len(ranges) {
			continue
		}
		r, isNODATA, proven := nsecAppendixB(ranges[i], qname)
		if !proven || isNODATA {
			continue // ENTs exist — wildcards never match them
		}
		covering = r
		break
	}
	if covering == nil {
		return nil, nil, false
	}
	// The covering proof must itself be live — an expired interval proves
	// nothing about the current zone state (the name may have been created
	// after the interval's evidence went stale).
	if covering.ttl-int(now-covering.ts) <= 0 {
		return nil, nil, false
	}
	wildcard := nsecWildcardAt(nsecClosestEncloser(qname, covering.owner, covering.next))
	// Positive: a previously seen expansion of this exact wildcard carries qtype.
	if we := s.wildcardEntryFor(zone.key.apex, qclass, wildcard, qtype); we != nil {
		if remaining := we.ttl - int(now-we.ts); remaining > 0 {
			return rewriteOwnerSet(we.rrset, qname, remaining),
				buildProofAuthority(covering, remaining), true
		}
	}
	// Wildcard NODATA: the exact NSEC at the wildcard owner (cached as an
	// interval of its own) without qtype or CNAME in its bitmap.
	if i, found := nsecExactIndex(ranges, wildcard); found {
		if r, isNODATA := nsecNODATA(ranges[i], wildcard, qtype); isNODATA {
			if r.ttl-int(now-r.ts) > 0 && r.soa != nil {
				return nil, buildSynthesizedAuthority(dedupRanges(covering, r), now), true
			}
		}
	}
	return nil, nil, false
}

// synthesizeWildcardNSEC3 synthesizes from the cache-deduced wildcard of an
// NSEC3 zone: the closest-encloser walk proves qname nonexistent (§8.8), the
// wildcard table carries the expansion (positive), or an exact NSEC3 at
// H("*.CE") proves qtype absent (NODATA, §8.7) — all in non-Opt-Out space.
func (s *Cache) synthesizeWildcardNSEC3(qclass uint16, zone *nsecZone, qname string, qtype uint16, now int64) (answer, authority []dns.RR, ok bool) {
	ranges := zone.ranges
	hashName := newBoundedNSEC3Hasher(zone.params)
	h := hashName(qname)
	if h == "" {
		return nil, nil, false
	}
	if _, exists := nsec3ExactIndex(ranges, h); exists {
		return nil, nil, false // the name exists — no wildcard applies
	}
	ce, ceRec, cover, walkOK := nsec3ClosestEncloser(ranges, hashName, qname, now)
	if !walkOK || cover.optOut {
		return nil, nil, false
	}
	// The covering proof must itself be live (see synthesizeWildcardNSEC).
	if cover.ttl-int(now-cover.ts) <= 0 {
		return nil, nil, false
	}
	wildcard := nsecWildcardAt(ce)
	// Positive: a previously seen expansion of this exact wildcard carries qtype.
	if we := s.wildcardEntryFor(zone.key.apex, qclass, wildcard, qtype); we != nil {
		if remaining := we.ttl - int(now-we.ts); remaining > 0 {
			return rewriteOwnerSet(we.rrset, qname, remaining),
				buildProofAuthority(cover, remaining), true
		}
	}
	// Wildcard NODATA (§8.7): the exact NSEC3 at H(wildcard) without qtype.
	wh := hashName(wildcard)
	if wh == "" {
		return nil, nil, false
	}
	if i, found := nsec3ExactIndex(ranges, wh); found {
		r := ranges[i]
		if !r.optOut {
			if nsec3, _ := r.rrset[0].(*dns.NSEC3); nsec3 != nil &&
				(slices.Contains(nsec3.TypeBitMap, dns.TypeSOA) ||
					!slices.Contains(nsec3.TypeBitMap, dns.TypeNS)) &&
				!slices.Contains(nsec3.TypeBitMap, dns.TypeCNAME) &&
				!slices.Contains(nsec3.TypeBitMap, qtype) {
				remaining := r.ttl - int(now-r.ts)
				if remaining > 0 && r.soa != nil {
					auth := buildSynthesizedAuthority(dedupRanges(ceRec, cover, r), now)
					return nil, auth, true
				}
			}
		}
	}
	return nil, nil, false
}

// wildcardEntryFor returns the cached expansion for one wildcard name and
// qtype (nil when absent).  Tables are copy-on-write immutable — safe past
// the read lock.
func (s *Cache) wildcardEntryFor(apex string, qclass uint16, wildcard string, qtype uint16) *wildcardEntry {
	s.nsecMu.RLock()
	defer s.nsecMu.RUnlock()
	tbl := s.nsecWild[wildcardZoneKey{apex: apex, class: qclass}]
	if tbl == nil {
		return nil
	}
	return (*tbl)[wildcardKey{name: wildcard, qtype: qtype}]
}

// IndexWildcard feeds one validated positive answer's wildcard expansions into
// the wildcard cache.  An RRset whose owner has more labels than its covering
// RRSIG's Labels field was created by wildcard expansion (RFC 4035 §5.3.4) —
// the complete expanded RRset plus all covering RRSIGs are cached under the
// literal wildcard name so other names denied by cached NSEC/NSEC3 ranges can
// be synthesized without breaking downstream RRSIG verification.
func (s *Cache) IndexWildcard(qname string, qclass uint16, answer, authority []dns.RR) {
	if len(answer) == 0 {
		return
	}
	qname = dnsutil.Canonical(qname)
	soa := firstSOA(authority)
	var soaApex string
	if soa != nil {
		soaApex = dnsutil.Canonical(soa.Hdr.Name)
		if !isBelowZone(soaApex, qname) {
			return
		}
	}
	now := log.NowUnix()

	// Collect covering RRSIGs from answer (RFC 4035 §3.1.1 standard location)
	// and authority (tolerated for non-standard/test inputs).
	var sigs []*dns.RRSIG
	for _, section := range [2][]dns.RR{answer, authority} {
		for _, rr := range section {
			if sig, ok := rr.(*dns.RRSIG); ok {
				sigs = append(sigs, sig)
			}
		}
	}
	if len(sigs) == 0 {
		return
	}

	// Group answer data records into complete RRsets by (canonical owner, type).
	groups := make(map[wildcardRRGroup][]dns.RR)
	var order []wildcardRRGroup
	for _, rr := range answer {
		typ := dns.RRToType(rr)
		if !wildcardCacheableType(typ) {
			continue
		}
		key := wildcardRRGroup{owner: dnsutil.Canonical(rr.Header().Name), qtype: typ}
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], rr)
	}

	var entries []keyedWildcard
	for _, gk := range order {
		rrs := groups[gk]
		ownerLabels := dnsutil.Labels(gk.owner)
		var matchedSigs []*dns.RRSIG
		var wildcard, apex string
		for _, sig := range sigs {
			// RFC 4035 §5.3.4: owner labels > RRSIG Labels ⇔ wildcard expansion.
			if sig.TypeCovered != gk.qtype || !dns.EqualName(sig.Header().Name, gk.owner) || ownerLabels <= int(sig.Labels) {
				continue
			}
			wc := nsecWildcardAt(wildcardAncestor(gk.owner, int(sig.Labels)))
			if wc == "" {
				continue
			}
			a := soaApex
			if a == "" && sig.SignerName != "" {
				a = dnsutil.Canonical(sig.SignerName)
			}
			if a == "" || !isBelowZone(a, qname) || !isBelowZone(a, wc) {
				continue
			}
			if wildcard == "" {
				wildcard = wc
				apex = a
			}
			if wc == wildcard {
				matchedSigs = append(matchedSigs, sig)
			}
		}
		if len(matchedSigs) == 0 {
			continue
		}
		ttl := config.DefaultMaxCacheableTTL
		rrset := make([]dns.RR, 0, len(rrs)+len(matchedSigs))
		for _, rr := range rrs {
			if t := int(rr.Header().TTL); t < ttl {
				ttl = t
			}
			rrset = append(rrset, rr.Clone())
		}
		for _, sig := range matchedSigs {
			rrset = append(rrset, sig.Clone())
			if remaining64 := int64(sig.Expiration) - now; remaining64 > 0 && remaining64 < int64(ttl) {
				ttl = int(remaining64) //nolint:gosec // G115: DNS TTL — protocol-bounded by uint32 seconds
			}
		}
		if ttl <= 0 {
			continue
		}
		entries = append(entries, keyedWildcard{
			apex: apex,
			key:  wildcardKey{name: wildcard, qtype: gk.qtype},
			e:    &wildcardEntry{rrset: rrset, ts: now, ttl: ttl},
		})
	}
	if len(entries) == 0 {
		return
	}
	byApex := make(map[string][]keyedWildcard)
	for _, kw := range entries {
		byApex[kw.apex] = append(byApex[kw.apex], kw)
	}
	for apex, list := range byApex {
		s.insertWildcardEntries(wildcardZoneKey{apex: apex, class: qclass}, list, now)
	}
}

// wildcardCacheableType reports whether positive wildcard synthesis is safe
// for typ: CNAME/DNAME redirections require chasing targets, DS belongs to the
// parent side, and zone-cut/DNSSEC structural types must not synthesize.
func wildcardCacheableType(typ uint16) bool {
	switch typ {
	case dns.TypeRRSIG, dns.TypeCNAME, dns.TypeDNAME, dns.TypeDS,
		dns.TypeNS, dns.TypeSOA, dns.TypeNSEC, dns.TypeNSEC3:
		return false
	}
	return true
}

// wildcardAncestor keeps the rightmost labels count of owner — the wildcard's
// parent name its RRSIG Labels field points at (RFC 4034 §3.1.8.1: Labels
// counts neither the "*" nor the root).  Returns "." for labels == 0 and ""
// when labels covers the whole name.
func wildcardAncestor(owner string, labels int) string {
	canon := dnsutil.Canonical(owner)
	if labels < 0 {
		return ""
	}
	if labels == 0 {
		return "."
	}
	full := strings.Split(canon, ".")
	full = full[:len(full)-1] // drop the empty string after the trailing dot
	if labels >= len(full) {
		return ""
	}
	return strings.Join(full[len(full)-labels:], ".") + "."
}

// insertWildcardEntries merges validated wildcard expansions into the zone's
// wildcard table (copy-on-write, oldest-evicting at the range cap).
func (s *Cache) insertWildcardEntries(key wildcardZoneKey, entries []keyedWildcard, now int64) {
	s.nsecMu.Lock()
	defer s.nsecMu.Unlock()
	if s.nsecWild == nil {
		s.nsecWild = make(map[wildcardZoneKey]*wildcardTable)
	}
	if len(s.nsecWild) >= config.DefaultAggressiveNSECZones {
		s.evictWildcardZoneLocked()
	}
	tbl := s.nsecWild[key]
	if tbl != nil {
		snapshot := make(wildcardTable, len(*tbl))
		maps.Copy(snapshot, *tbl)
		tbl = &snapshot
	} else {
		t := make(wildcardTable, len(entries))
		tbl = &t
	}
	for _, kw := range entries {
		(*tbl)[kw.key] = kw.e
	}
	for k, e := range *tbl {
		if e.ts+int64(e.ttl) <= now { //nolint:gosec // G115: unix seconds fit int64
			delete(*tbl, k)
		}
	}
	for len(*tbl) > config.DefaultAggressiveNSECRangePerZone {
		var oldest wildcardKey
		oldestTS := now
		first := true
		for k, e := range *tbl {
			if first || e.ts < oldestTS {
				oldest, oldestTS, first = k, e.ts, false
			}
		}
		delete(*tbl, oldest)
	}
	s.nsecWild[key] = tbl
}

// evictWildcardZoneLocked drops an arbitrary wildcard table when the zone cap
// is reached (map iteration order is random — every table is equally fresh;
// entries are TTL-bound and re-learned from traffic).
func (s *Cache) evictWildcardZoneLocked() {
	for k := range s.nsecWild {
		delete(s.nsecWild, k)
		return
	}
}

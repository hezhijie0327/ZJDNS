// Aggressive negative caching (RFC 8198): an in-memory index of RRSIG-verified
// NSEC/NSEC3 ranges fed by validated negative answers, and the synthesis of
// NXDOMAIN/NODATA responses for names those ranges already deny.
//
// Only records that individually passed signature verification are indexed —
// the raw authority section of a validated response may hold unverified
// extras, and synthesizing from those would manufacture unauthenticated
// denials (RFC 8198 App. B: "If the NSEC record has not been verified as
// secure, discard it").  The index is memory-only: a restart re-learns ranges
// as fresh negatives resolve.
package cache

import (
	"maps"
	"slices"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// nsecZoneKey identifies one zone's denial table: apex, class, and whether
// the zone is indexed in NSEC or NSEC3 form (a zone signs with one or the
// other; both tables are kept independently so a re-signing transition that
// briefly serves both stays correct).
type nsecZoneKey struct {
	apex  string // canonical SOA owner of the negative answer's zone
	class uint16
	nsec3 bool
}

// nsec3Params captures the hash parameters shared by every NSEC3 record of a
// zone (RFC 5155 §7.2 — records with differing parameters never mix).
type nsec3Params struct {
	hash       uint8
	iterations uint16
	salt       string
}

// nsecRange is one authenticated denial interval.  For NSEC zones owner/next
// are canonical names; for NSEC3 zones they are the lowercase owner-hash and
// next-hash labels (equal length → lexicographic compare is numeric compare).
type nsecRange struct {
	owner string
	next  string
	// soa is the zone SOA a synthesized response leads with; rrset holds the
	// typed *dns.NSEC / *dns.NSEC3 followed by its paired RRSIGs — the proof
	// records a synthesized response serves.  All clones, isolated from the
	// serve path's in-place TTL rewrites.
	soa    dns.RR
	rrset  []dns.RR
	ts     int64 // log.NowUnix() at index time
	ttl    int   // aggressive effective TTL (≤ DefaultAggressiveNegativeTTL)
	optOut bool  // NSEC3 only — an Opt-Out interval proves nothing (RFC 8198 §5.2)
}

// nsecZone is one zone's copy-on-write interval table.  Readers work on the
// immutable ranges slice under RLock; writers replace it wholesale.
type nsecZone struct {
	key    nsecZoneKey
	params nsec3Params
	ranges []*nsecRange // sorted by owner
	lastTS int64        // newest insert — zone-eviction heuristic
}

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

// nsec3OptOutFlag is RFC 5155 §6.1 bit 0x01 of the NSEC3 flags field.
const nsec3OptOutFlag = 0x01

// IndexNegative feeds one validated negative answer into the denial index.
// proof carries the RRSIG-verified NSEC/NSEC3 records (QueryResult.DenialProof);
// authority supplies the zone SOA and the paired RRSIGs.  Everything else —
// positivity, bogus results — is the caller's gate (StoreIfCacheable).
func (s *Cache) IndexNegative(qname string, qclass uint16, proof, authority []dns.RR) {
	if len(proof) == 0 {
		return
	}
	qname = dnsutil.Canonical(qname)
	soa := firstSOA(authority)
	var apex string
	negTTL := config.DefaultAggressiveNegativeTTL
	if soa != nil {
		apex = dnsutil.Canonical(soa.Hdr.Name)
		// RFC 8198 §5.4: the effective TTL of aggressively served negatives is
		// the RFC 2308 §5 negative TTL capped at the 3-hour suggestion.
		negTTL = min(int(soa.Hdr.TTL), int(soa.Minttl), config.DefaultAggressiveNegativeTTL)
	} else {
		// Positive wildcard expansions carry covering NSEC/NSEC3 records in
		// Authority without a zone SOA (RFC 4035 §3.1.3). Derive the apex from
		// the paired denial RRSIG so the covering interval still feeds §5.3
		// wildcard synthesis; buildSynthesizedAuthority requires r.soa != nil,
		// so SOA-less intervals never synthesize negatives.
		apex = proofSignerApex(proof, authority)
		if apex == "" {
			return
		}
	}
	if !isBelowZone(apex, qname) {
		return
	}
	now := log.NowUnix()

	var nsecRanges, nsec3Ranges []*nsecRange
	var params nsec3Params
	for _, rr := range proof {
		switch n := rr.(type) {
		case *dns.NSEC:
			// RFC 9824 §6: compact-denial records (online-signed, NXNAME bit)
			// are minted per query and their ranges prove nothing beyond the
			// queried name — indexing them would let RFC 8198 synthesis reuse
			// intervals the authority never asserted.  The plain cache serves
			// the compact denial for its own name (meta.CompactRestored).
			if slices.Contains(n.TypeBitMap, dns.TypeNXNAME) {
				continue
			}
			ttlCap := negTTL
			if soa == nil {
				ttlCap = min(int(n.Hdr.TTL), negTTL)
			}
			if r := buildNSECRange(n, soa, authority, now, ttlCap); r != nil {
				nsecRanges = append(nsecRanges, r)
			}
		case *dns.NSEC3:
			if slices.Contains(n.TypeBitMap, dns.TypeNXNAME) {
				continue
			}
			ttlCap := negTTL
			if soa == nil {
				ttlCap = min(int(n.Hdr.TTL), negTTL)
			}
			r, p := buildNSEC3Range(n, soa, authority, now, ttlCap)
			if r != nil {
				nsec3Ranges = append(nsec3Ranges, r)
				if params == (nsec3Params{}) {
					params = p
				}
			}
		}
	}
	s.insertRanges(nsecZoneKey{apex: apex, class: qclass}, nsecRanges, nsec3Ranges, params, now)
}

// proofSignerApex returns the canonical SignerName of an RRSIG in authority
// covering one of the verified NSEC/NSEC3 records in proof ("" if none).
func proofSignerApex(proof, authority []dns.RR) string {
	for _, rr := range proof {
		covered := dns.RRToType(rr)
		name := rr.Header().Name
		for _, cand := range authority {
			sig, ok := cand.(*dns.RRSIG)
			if ok && sig.TypeCovered == covered && dns.EqualName(sig.Header().Name, name) && sig.SignerName != "" {
				return dnsutil.Canonical(sig.SignerName)
			}
		}
	}
	return ""
}

// SynthesizeNegative answers a query from the denial index when cached and
// verified NSEC/NSEC3 ranges already cover it (RFC 8198 §5).  Returns the
// rcode and the authority records (SOA + the full proof rrset, TTLs adjusted)
// for a synthesizable denial; ok=false otherwise — the caller must then
// resolve normally (RFC 8198 App. A: any synthesis gap falls back to
// resolution).  The proof set ships every record a downstream validator
// needs (RFC 4035 §5.4 / RFC 5155 §8.3-§8.4), and the response lives only
// while its youngest member does — an expired record can no longer vouch
// for its slice of the proof.
func (s *Cache) SynthesizeNegative(qname string, qtype, qclass uint16) (rcode uint16, authority []dns.RR, ok bool) {
	qname = dnsutil.Canonical(qname)
	now := log.NowUnix()

	// The most specific (longest) enclosing apex wins — e.g. a name under a
	// signed sub-zone must not be answered from the parent's delegation-level
	// table (except DS, which belongs to the parent side of the cut).
	zone := s.nsecZoneFor(qname, qtype, qclass)
	if zone == nil {
		return 0, nil, false
	}

	var proof []*nsecRange
	var isNODATA bool
	if zone.key.nsec3 {
		proof, isNODATA = synthesizeNSEC3(zone.ranges, zone.params, qname, qtype, now)
	} else {
		proof, isNODATA = synthesizeNSEC(zone.ranges, qname, qtype, now)
	}
	if len(proof) == 0 {
		return 0, nil, false
	}
	for _, r := range proof {
		if r.ttl-int(now-r.ts) <= 0 {
			return 0, nil, false // an expired member voids the whole proof
		}
	}
	auth := buildSynthesizedAuthority(proof, now)
	if auth == nil {
		return 0, nil, false
	}
	rcode = dns.RcodeNameError
	if isNODATA {
		rcode = dns.RcodeSuccess
	}
	if log.IsDebug() {
		log.Debugf("CACHE: RFC 8198 synthesized %s for %s (type=%s) from %d cached NSEC proof record(s)", dns.RcodeToString[rcode], qname, dns.TypeToString[qtype], len(proof))
	}
	return rcode, auth, true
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

// nsecZoneFor returns the zone table with the most specific apex containing
// qname (nil when none does). For DS queries (except at "."), a child zone's
// own table is skipped so DS always consults the parent side of the cut
// (RFC 4035 §5.2, RFC 6840 §4.1). Falls back to the root zone table "." so
// nonexistent TLDs can be synthesized from cached root NSEC ranges.
func (s *Cache) nsecZoneFor(qname string, qtype, qclass uint16) *nsecZone {
	idx := s.nsecTLD.Load()
	if idx == nil {
		return nil
	}
	var zone *nsecZone
	consider := func(list []*nsecZone) {
		for _, z := range list {
			if z.key.class != qclass || !isBelowZone(z.key.apex, qname) {
				continue
			}
			// DS belongs to the parent zone: never let a child apex table
			// synthesize DS NODATA for its own apex name.
			if qtype == dns.TypeDS && qname != "." && z.key.apex == qname {
				continue
			}
			if zone == nil || len(z.key.apex) > len(zone.key.apex) {
				zone = z
			}
		}
	}
	tldKey := nsecTLDKey(qname)
	consider((*idx)[tldKey])
	if zone == nil && tldKey != "." {
		consider((*idx)["."])
	}
	return zone
}

// isBelowZone reports whether qname is equal to or below apex (handles the
// root zone "." explicitly).
func isBelowZone(apex, qname string) bool {
	if apex == "." {
		return true
	}
	return dnsutil.IsBelow(apex, qname)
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

// buildProofAuthority clones a range's NSEC/NSEC3 rrset (no SOA — the proof
// section of a synthesized POSITIVE response; the SOA marks a negative).
func buildProofAuthority(r *nsecRange, remaining int) []dns.RR {
	return rewriteOwnerSet(r.rrset, r.rrset[0].Header().Name, remaining)
}

// rewriteOwnerSet clones records with the owner name and TTL rewritten —
// the RFC 4035 §5.3.2 wildcard-expansion form (the RRSIG Labels field is
// untouched: validators strip qname's labels back to the wildcard name).
func rewriteOwnerSet(rrs []dns.RR, name string, ttl int) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		c := rr.Clone()
		c.Header().Name = name
		c.Header().TTL = uint32(ttl) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
		out[i] = c
	}
	return out
}

// ── Wildcard index (RFC 8198 §5.3, RFC 4035 §5.3.4) ──────────────────────────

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

// buildNSECRange pairs one verified NSEC with its RRSIGs and the negative TTL.
// nextHasZeroLabel reports whether the name's leftmost label begins with a
// zero octet — the RFC 9824 §3.1 compact-denial successor sentinel
// ("\000.qname").  BIND9 refuses to cache such NSECs for the same reason
// (resolver.c has_000_label): they are minted per query, and this also
// catches white-lies minimally-covering records that carry no NXNAME bit.
func nextHasZeroLabel(next string) bool {
	label, _, _ := strings.Cut(dnsutil.Canonical(next), ".")
	return label != "" && label[0] == 0
}

func buildNSECRange(n *dns.NSEC, soa *dns.SOA, authority []dns.RR, now int64, negTTL int) *nsecRange {
	if nextHasZeroLabel(n.NextDomain) {
		return nil
	}
	rrset, ttl := pairedRRset(n, authority, dns.TypeNSEC, now, negTTL)
	// A proof without its RRSIGs (they rode in a section the pairing does
	// not scan) can never be re-served as verified — mirror IndexWildcard's
	// len(rrset) < 2 rejection.
	if len(rrset) < 2 || ttl <= 0 {
		return nil
	}
	var soaClone dns.RR
	if soa != nil {
		soaClone = soa.Clone()
	}
	return &nsecRange{
		owner: dnsutil.Canonical(n.Header().Name),
		next:  dnsutil.Canonical(n.NextDomain),
		soa:   soaClone,
		rrset: rrset,
		ts:    now,
		ttl:   ttl,
	}
}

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

// pairedRRset clones rr plus the RRSIGs from authority that cover it, and
// caps the interval TTL by the paired signatures' remaining validity — an
// aggressively served proof must never outlive the signature that backs it.
func pairedRRset(rr dns.RR, authority []dns.RR, covered uint16, now int64, negTTL int) (rrset []dns.RR, ttl int) {
	name := rr.Header().Name
	rrset = make([]dns.RR, 0, 2)
	rrset = append(rrset, rr.Clone())
	ttl = negTTL
	for _, cand := range authority {
		sig, ok := cand.(*dns.RRSIG)
		if !ok || sig.TypeCovered != covered || !dns.EqualName(sig.Header().Name, name) {
			continue
		}
		rrset = append(rrset, sig.Clone())
		// The proof holds while ANY paired signature is unexpired.
		if remaining64 := int64(sig.Expiration) - now; remaining64 > 0 && remaining64 < int64(ttl) {
			ttl = int(remaining64) //nolint:gosec // G115: DNS TTL — protocol-bounded by uint32 seconds
		}
	}
	return rrset, ttl
}

// insertRanges replaces the affected zone tables with copy-on-write updated,
// owner-sorted versions.  nsecRanges and nsec3Ranges carry the new intervals
// (either may be empty when the answer proved nothing indexable).
func (s *Cache) insertRanges(key nsecZoneKey, nsecRanges, nsec3Ranges []*nsecRange, params nsec3Params, now int64) {
	if len(nsecRanges) == 0 && len(nsec3Ranges) == 0 {
		return
	}
	s.nsecMu.Lock()
	defer s.nsecMu.Unlock()
	if s.nsecZones == nil {
		s.nsecZones = make(map[nsecZoneKey]*nsecZone)
	}
	// One call can insert up to two zones (NSEC + NSEC3 keys differ) — evict
	// down to cap-len(new)+1 so the table never exceeds the bound.
	newZones := 0
	if len(nsecRanges) > 0 {
		newZones++
	}
	if len(nsec3Ranges) > 0 {
		newZones++
	}
	for len(s.nsecZones) > config.DefaultAggressiveNSECZones-newZones {
		s.evictNSECZoneLocked(now)
	}
	if len(nsecRanges) > 0 {
		s.nsecZones[key] = upsertNSECZone(s.nsecZones[key], key, nsec3Params{}, nsecRanges, now, false)
	}
	if len(nsec3Ranges) > 0 {
		k := key
		k.nsec3 = true
		s.nsecZones[k] = upsertNSECZone(s.nsecZones[k], k, params, nsec3Ranges, now, true)
	}
	s.rebuildNSECIndexLocked()
}

// rebuildNSECIndexLocked regenerates the TLD index for nsecZoneFor — called
// with nsecMu held after any zone-table mutation (inserts are rare relative
// to reads, so a wholesale rebuild is the cheap side of the trade).
func (s *Cache) rebuildNSECIndexLocked() {
	idx := make(map[string][]*nsecZone, len(s.nsecZones))
	for _, z := range s.nsecZones {
		k := nsecTLDKey(z.key.apex)
		idx[k] = append(idx[k], z)
	}
	s.nsecTLD.Store(&idx)
}

// nsecTLDKey returns the rightmost two labels of a canonical name — the
// narrowest suffix every zone containing that name must share.
func nsecTLDKey(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i <= 0 {
		return name
	}
	j := strings.LastIndexByte(name[:i], '.')
	return name[j+1:]
}

// upsertNSECZone merges newRanges into the zone's interval table (nil builds
// one), keeping the slice sorted by owner and bounded by
// DefaultAggressiveNSECRangePerZone.  NSEC tables sort by DNS canonical
// ordering; NSEC3 tables by hash string (equal-length base32hex — lexicographic
// compare is numeric compare).
func upsertNSECZone(existing *nsecZone, key nsecZoneKey, params nsec3Params, newRanges []*nsecRange, now int64, nsec3 bool) *nsecZone {
	z := existing
	if z == nil {
		z = &nsecZone{key: key, params: params}
	} else {
		// Copy-on-write: readers may hold the old slice under RLock.
		z = &nsecZone{key: z.key, params: z.params, ranges: slices.Clone(z.ranges)}
		// NSEC3 parameter transition (zone re-signed with new hash params):
		// mixed-parameter intervals cannot be queried coherently — start a
		// fresh table for the new parameters and let the old entries expire.
		if params != (nsec3Params{}) && z.params != params {
			z.ranges = nil
			z.params = params
		}
	}
	z.ranges = append(z.ranges, newRanges...)
	// Stable sort: within one owner the appended (newest) interval sorts
	// last, which the dedup below relies on.
	slices.SortStableFunc(z.ranges, func(a, b *nsecRange) int {
		if nsec3 {
			return strings.Compare(a.owner, b.owner)
		}
		return zdnsutil.CanonicalCompare(a.owner, b.owner)
	})
	z.ranges = pruneNSECRange(z.ranges, now)
	if len(z.ranges) > config.DefaultAggressiveNSECRangePerZone {
		z.ranges = z.ranges[len(z.ranges)-config.DefaultAggressiveNSECRangePerZone:]
	}
	z.lastTS = now
	return z
}

// pruneNSECRange removes expired intervals and duplicate owners (the newest
// interval for an owner wins — e.g. a re-queried name refreshing its proof).
func pruneNSECRange(ranges []*nsecRange, now int64) []*nsecRange {
	out := ranges[:0:0]
	for _, r := range ranges {
		if r.ts+int64(r.ttl) <= now {
			continue
		}
		if len(out) > 0 && out[len(out)-1].owner == r.owner {
			out[len(out)-1] = r // sorted by owner: last of a run is the newest
			continue
		}
		out = append(out, r)
	}
	return out
}

// evictNSECZoneLocked drops the least recently fed zone table when the zone
// cap is reached.
func (s *Cache) evictNSECZoneLocked(now int64) {
	var oldest nsecZoneKey
	oldestTS := now
	first := true
	for k, z := range s.nsecZones {
		if first || z.lastTS < oldestTS {
			oldest, oldestTS, first = k, z.lastTS, false
		}
	}
	delete(s.nsecZones, oldest)
	s.rebuildNSECIndexLocked()
}

// ── NSEC synthesis (RFC 8198 §5.1, RFC 4035 §5.4, RFC 8198 App. B) ──────────

// synthesizeNSEC applies RFC 4035 §5.4 over the cached interval table and
// classifies the outcome per RFC 8198 Appendix B (NXDOMAIN vs ENT-NODATA).
// The returned set carries every record the response must ship: the covering
// interval, plus — for NXDOMAIN — the NSEC covering the wildcard at the
// closest encloser (§5.4 step 6), so a downstream validator finds the same
// proof set an authoritative server would send.
func synthesizeNSEC(ranges []*nsecRange, qname string, qtype uint16, now int64) ([]*nsecRange, bool) {
	// Exact match — the name exists: NODATA when the bitmap lacks the qtype
	// (and CNAME, RFC 6840 §4.3).
	if i, ok := nsecExactIndex(ranges, qname); ok {
		r, nodata := nsecNODATA(ranges[i], qname, qtype)
		if r == nil {
			return nil, false
		}
		return []*nsecRange{r}, nodata
	}

	// Covering candidates: the interval whose owner is the largest one below
	// qname, plus the table's last interval (its RFC 8198 App. B wrap-around
	// leg covers names sorting before every owner).
	for _, i := range []int{nsecCoveringIndex(ranges, qname), len(ranges) - 1} {
		if i < 0 || i >= len(ranges) {
			continue
		}
		r, isNODATA, proven := nsecAppendixB(ranges[i], qname)
		if !proven {
			continue
		}
		if isNODATA {
			return []*nsecRange{r}, true
		}
		// RFC 4035 §5.4 step 6: NXDOMAIN additionally requires proof that no
		// wildcard covers the name — "*.closest-encloser" must fall inside a
		// cached interval, else a wildcard might exist and match.
		if wc, denied := nsecWildcardDenied(ranges, r, qname, now); denied {
			return dedupRanges(r, wc), false
		}
	}
	return nil, false
}

// nsecExactIndex binary-searches the canonically sorted table for owner ==
// name.
func nsecExactIndex(ranges []*nsecRange, name string) (int, bool) {
	return slices.BinarySearchFunc(ranges, name, func(r *nsecRange, n string) int {
		return zdnsutil.CanonicalCompare(r.owner, n)
	})
}

// nsecCoveringIndex returns the index of the interval with the largest owner
// ≤ qname, or -1 when qname sorts before every owner.
func nsecCoveringIndex(ranges []*nsecRange, qname string) int {
	i, _ := nsecExactIndex(ranges, qname)
	return i - 1
}

// nsecAppendixB classifies what the covering interval proves about qname
// (RFC 8198 Appendix B).  Returns (range, ENT-NODATA, proven).
func nsecAppendixB(r *nsecRange, qname string) (*nsecRange, bool, bool) {
	owner, next := r.owner, r.next
	// "If the given name sorts before or matches the NSEC owner name,
	// discard" — a match was already handled as the exact-match NODATA case.
	if zdnsutil.CanonicalCompare(qname, owner) <= 0 {
		return nil, false, false
	}
	// "If the given name is a subdomain of the NSEC owner name and the NS bit
	// is present and the SOA bit is absent, then discard — the NSEC is from a
	// parent zone" (delegation intervals prove nothing below the cut).
	if dnsutil.IsBelow(owner, qname) {
		if nsec, _ := r.rrset[0].(*dns.NSEC); nsec != nil {
			// RFC 6840 §4.1: the same subtree bar applies to a DNAME-bit
			// owner — the DNAME redirects (occludes) everything below, so
			// this interval proves nothing about qname.
			if slices.Contains(nsec.TypeBitMap, dns.TypeDNAME) {
				return nil, false, false
			}
			if slices.Contains(nsec.TypeBitMap, dns.TypeNS) &&
				!slices.Contains(nsec.TypeBitMap, dns.TypeSOA) {
				return nil, false, false
			}
		}
	}
	// Interval membership, split by wrap-around shape.
	if zdnsutil.CanonicalCompare(owner, next) < 0 {
		// Normal shape: qname must sort strictly before next.
		if zdnsutil.CanonicalCompare(qname, next) >= 0 {
			return nil, false, false
		}
	} else {
		// Wrap-around: only the (apex, next) leg is used — qname must be
		// next itself or below it.
		if !dnsutil.IsBelow(next, qname) {
			return nil, false, false
		}
	}
	// "If the next domain name is a subdomain of the given name, you have an
	// ENT" — a name below qname exists, so qname exists as an empty
	// non-terminal: NODATA, no wildcard check needed (wildcards never match
	// existing names).
	if next != qname && dnsutil.IsBelow(qname, next) {
		return r, true, true
	}
	return r, false, true
}

// nsecWildcardDenied checks that "*.closest-encloser" of qname implied by the
// covering interval does not exist and is covered by a live, non-occluded
// interval (RFC 4035 §5.4 step 6, RFC 6840 §4.1).
func nsecWildcardDenied(ranges []*nsecRange, covering *nsecRange, qname string, now int64) (*nsecRange, bool) {
	wildcard := nsecWildcardAt(nsecClosestEncloser(qname, covering.owner, covering.next))
	if i, exact := nsecExactIndex(ranges, wildcard); exact {
		if ranges[i].ttl-int(now-ranges[i].ts) > 0 {
			return nil, false // exact wildcard NSEC exists — contradicts NXDOMAIN
		}
	}
	for _, i := range []int{nsecCoveringIndex(ranges, wildcard), len(ranges) - 1} {
		if i < 0 || i >= len(ranges) {
			continue
		}
		r := ranges[i]
		if r.ttl-int(now-r.ts) <= 0 {
			continue
		}
		if _, isNODATA, proven := nsecAppendixB(r, wildcard); proven && !isNODATA {
			return r, true
		}
	}
	return nil, false
}

// nsecNODATA reports whether an exact-owner NSEC denies qtype at that name.
func nsecNODATA(r *nsecRange, qname string, qtype uint16) (*nsecRange, bool) {
	nsec, _ := r.rrset[0].(*dns.NSEC)
	if nsec == nil {
		return nil, false
	}
	hasSOA := slices.Contains(nsec.TypeBitMap, dns.TypeSOA)
	// RFC 6840 §4.1 / RFC 4035 §5.2: a child zone apex NSEC (SOA present)
	// never proves absence of DS in the parent zone (except at root ".").
	if qtype == dns.TypeDS && hasSOA && qname != "." {
		return nil, false
	}
	// RFC 6840 §4.1: an NS-without-SOA bitmap is a delegation point's record —
	// it proves "no DS at the cut" and nothing about the other types the child
	// zone may serve at this very name.
	if slices.Contains(nsec.TypeBitMap, dns.TypeNS) && !hasSOA {
		if qtype == dns.TypeDS && !slices.Contains(nsec.TypeBitMap, dns.TypeDS) {
			return r, true
		}
		return nil, false
	}
	// NODATA for qtype ANY would assert the name carries no data at all —
	// the bitmap proves the opposite whenever it lists anything.  (Unbound
	// skips ANY the same way; NXDOMAIN synthesis stays allowed.)
	if qtype == dns.TypeANY {
		return nil, false
	}
	if slices.Contains(nsec.TypeBitMap, dns.TypeCNAME) {
		return nil, false // a CNAME exists — the name resolves (RFC 6840 §4.3)
	}
	if slices.Contains(nsec.TypeBitMap, qtype) {
		return nil, false // the qtype exists — never a denial
	}
	return r, true
}

// nsecWildcardAt returns the wildcard name at the closest encloser — the
// root encloser yields "*." ("*.." would be malformed).
func nsecWildcardAt(encloser string) string {
	if encloser == "" {
		return ""
	}
	if encloser == "." {
		return "*."
	}
	return "*." + encloser
}

// nsecClosestEncloser returns the closest encloser of qname implied by a
// covering NSEC interval (owner, next): the longest suffix of qname shared
// with either endpoint (RFC 4035 §5.4 / RFC 4592).
func nsecClosestEncloser(qname, owner, next string) string {
	n := max(sharedRightLabels(qname, owner), sharedRightLabels(qname, next))
	if n <= 0 {
		return "."
	}
	labels := dnsutil.Split(dnsutil.Canonical(qname))
	if n >= len(labels) {
		return dnsutil.Canonical(qname)
	}
	return dnsutil.Fqdn(strings.Join(labels[len(labels)-n:], "."))
}

func sharedRightLabels(a, b string) int {
	a = dnsutil.Canonical(a)
	b = dnsutil.Canonical(b)
	if a == "." || b == "." {
		return 0
	}
	la := dnsutil.Split(a)
	lb := dnsutil.Split(b)
	i, j, shared := len(la)-1, len(lb)-1, 0
	for i >= 0 && j >= 0 && la[i] == lb[j] {
		shared++
		i--
		j--
	}
	return shared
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

// ── NSEC3 synthesis (RFC 8198 §5.2, RFC 5155 §8) ─────────────────────────────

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

// ── Synthesized response material ────────────────────────────────────────────

// buildSynthesizedAuthority clones the proof ranges' records into a negative
// response's authority section: the zone SOA leads (carrying the RFC 2308 §5
// negative TTL the next cache hop applies), followed by every NSEC/NSEC3
// rrset with its RRSIGs — the full §5.4 / §8.3-§8.4 proof set a downstream
// validator needs.  Each record carries its own remaining validity; the SOA
// carries the strictest minimum (RFC 8198 §5.4: NSEC TTLs reduced to the
// negative TTL).
func buildSynthesizedAuthority(proof []*nsecRange, now int64) []dns.RR {
	var soa dns.RR
	remaining := 0
	total := 1
	for _, r := range proof {
		if r.soa == nil {
			return nil // the SOA marks a negative — without it nothing is servable
		}
		if soa == nil {
			soa = r.soa
		}
		if rem := r.ttl - int(now-r.ts); rem > 0 && (remaining == 0 || rem < remaining) {
			remaining = rem
		}
		total += len(r.rrset)
	}
	auth := make([]dns.RR, 0, total)
	soaCopy := soa.Clone()
	soaCopy.Header().TTL = uint32(remaining) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
	auth = append(auth, soaCopy)
	for _, r := range proof {
		ttl := r.ttl - int(now-r.ts)
		for _, rr := range r.rrset {
			c := rr.Clone()
			c.Header().TTL = uint32(ttl) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
			auth = append(auth, c)
		}
	}
	return auth
}

// dedupRanges returns the distinct non-nil ranges in order — a sparse table
// can let one interval fill two proof roles (e.g. wildcard cover ==
// next-closer cover).
func dedupRanges(ranges ...*nsecRange) []*nsecRange {
	out := ranges[:0:0]
	for _, r := range ranges {
		if r == nil || slices.Contains(out, r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// firstSOA returns the first SOA record of the slice, or nil.
func firstSOA(rrs []dns.RR) *dns.SOA {
	for _, rr := range rrs {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	return nil
}

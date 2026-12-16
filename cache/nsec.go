package cache

import (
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

// RFC 6672 §3.4.1 step 1: a resolver's CNAME-chain walk may redirect through
// a previously seen (cached) DNAME when the current answer carries no CNAME
// and no in-answer DNAME applies.  This file keeps the resolver-side cache of
// validated DNAME RRsets harvested during the recursive walk — the
// in-answer synthesis path lives in cname.go (synthesizeDNAMECNAME).
//
// Only cryptographically validated, in-zone DNAME RRsets are harvested: the
// entries feed an authenticated substitution, so a bogus or cross-zone DNAME
// must never drive synthesis (mirrors the RFC 8198 indexing discipline of
// "verified records only").  Zone-cut safety is two-sided: harvesting keeps
// only records stripCrossZoneRecords kept for the harvest zone, and a lookup
// applies an entry only to names still at-or-below the zone the entry was
// validated in.
//
// Memory-only, LRU-bounded (config.DefaultDNAMECacheSize); entries expire
// lazily at harvest TTL (the DNAME TTL capped by the remaining validity of
// its RRSIGs, RFC 4035 §5.3.3).  The stored records are shared read-only —
// consumers must not mutate them.

package resolver

import (
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// dnameCacheKey identifies one cached DNAME RRset: the canonical owner and
// the record class.
type dnameCacheKey struct {
	owner string
	class uint16
}

// dnameEntry is one cached validated DNAME RRset.  owner/target are stored
// canonicalized; proof holds the DNAME followed by its RRSIGs — the RFC 6672
// §2.4 proof records a YXDOMAIN chain result carries.  Entries expire
// lazily: fresh is ts+ttl over log.NowUnix().
type dnameEntry struct {
	owner  string
	target string
	class  uint16
	zone   string   // canonical harvest zone — the cut-safety scope
	proof  []dns.RR // DNAME + RRSIGs, shared read-only
	ts     int64    // log.NowUnix() at harvest
	ttl    int      // seconds — DNAME TTL capped by RRSIG validity
}

// fresh reports whether the entry has not yet expired (lazy expiry on read).
func (e *dnameEntry) fresh() bool {
	return e.ts+int64(e.ttl) > log.NowUnix()
}

// newDNAMECache builds the bounded validated-DNAME cache.
func newDNAMECache() *lrumap.Map[dnameCacheKey, *dnameEntry] {
	return lrumap.New[dnameCacheKey, *dnameEntry](config.DefaultDNAMECacheSize)
}

// harvestDNAMEs indexes the answer's DNAME RRsets (+ their RRSIGs) for later
// RFC 6672 §3.4.1 synthesis.  Only validated answers are harvested — the
// caller passes the same verdict the result would carry — and only records
// that survived stripCrossZoneRecords (the caller passes the stripped
// answer), so every entry is authenticated and in-zone.  A TTL-0 DNAME is
// never harvested: the entry would be stale before it could be used.
func (r *Recursive) harvestDNAMEs(answer []dns.RR, zone string, validated bool) {
	if !validated || len(answer) == 0 || r.dnames == nil {
		return
	}
	zone = zdnsutil.Canonical(dnsutil.Fqdn(zone))
	sigs := dnssec.CollectRRSIGs(answer)
	ts := log.NowUnix()
	for _, rr := range answer {
		d, ok := rr.(*dns.DNAME)
		if !ok {
			continue
		}
		paired := dnssec.FindRRSIGs(sigs, d.Header().Name, dns.TypeDNAME)
		if len(paired) == 0 {
			// RFC 4035 §5.3.3: no paired RRSIG — the signatures ride only in
			// sections the strip never emits, so an entry here would cache
			// unbounded by the signature validity window.
			continue
		}
		// RFC 4035 §5.3.3: a cached record must never outlive the validity
		// of the signature that authenticated it.
		ttl := int(d.Header().TTL)
		if sigCap := int(dnssec.SigValidityCap(paired)); sigCap < ttl {
			ttl = sigCap
		}
		if ttl <= 0 {
			continue
		}
		proof := make([]dns.RR, 0, 1+len(paired))
		proof = append(proof, d)
		for _, sig := range paired {
			proof = append(proof, sig)
		}
		r.dnames.Set(dnameCacheKey{owner: zdnsutil.Canonical(d.Header().Name), class: d.Header().Class}, &dnameEntry{
			owner:  zdnsutil.Canonical(d.Header().Name),
			target: zdnsutil.Canonical(d.Target),
			class:  d.Header().Class,
			zone:   zone,
			proof:  proof,
			ts:     ts,
			ttl:    ttl,
		})
		if log.IsDebug() {
			log.Debugf("RECURSION: harvested validated DNAME %s → %s for RFC 6672 §3.4.1 synthesis (ttl=%ds, zone=%s)",
				d.Header().Name, d.Target, ttl, zone)
		}
	}
}

// cachedDNAMECNAME applies the longest-matching cached validated DNAME to
// the question — the RFC 6672 §3.4.1 step 1 counterpart of the in-answer
// synthesizeDNAMECNAME.  Returns the synthesized CNAME (nil on miss), the
// §2.4 proof records for the YXDOMAIN case, and whether the substitution
// overflows the 255-octet name limit (RFC 6672 §2.2 — YXDOMAIN).
//
// Zone-cut safety: an entry applies only to a qname at-or-below the zone it
// was validated in, and only to a proper descendant of its owner (the owner
// itself is never redirected, RFC 6672 §2.2 Table 1).
func (r *Recursive) cachedDNAMECNAME(question Question) (*dns.CNAME, []dns.RR, bool) {
	if r.dnames == nil {
		return nil, nil, false
	}
	qname := dnsutil.Fqdn(question.Name)
	canonical := zdnsutil.Canonical(qname)
	if canonical == "." {
		return nil, nil, false
	}
	// Walk the ancestor owners deepest-first — the closest match wins
	// (§3.4.1: the resolver uses the DNAME at the closest ancestor).
	for owner, ok := dnameParentOwner(canonical); ok; owner, ok = dnameParentOwner(owner) {
		e, hit := r.dnames.Get(dnameCacheKey{owner: owner, class: question.Qclass})
		if !hit || !e.fresh() {
			continue
		}
		if !dns.EqualName(e.zone, canonical) && !dnsutil.IsBelow(e.zone, canonical) {
			continue // the qname left the entry's validated zone below a cut
		}
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME chain step for %s synthesized from cached DNAME %s → %s (RFC 6672 §3.4.1)",
				qname, e.owner, e.target)
		}
		cname, yxdomain := synthesizeFromDNAME(owner, e.target, e.class, uint32(max(e.ts+int64(e.ttl)-log.NowUnix(), 1)), qname) //nolint:gosec // G115: DNS TTLs fit in uint32
		return cname, e.proof, yxdomain
	}
	return nil, nil, false
}

// dnameParentOwner strips the leftmost label of a canonical FQDN — the next
// shallower ancestor owner.  ok=false at the root, ending the walk.
func dnameParentOwner(name string) (string, bool) {
	i := strings.IndexByte(name, '.')
	if i < 0 || i+1 >= len(name) {
		return "", false
	}
	return name[i+1:], true
}

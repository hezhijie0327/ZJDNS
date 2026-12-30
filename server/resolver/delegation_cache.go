package resolver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/defense"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// delegationEntry is one cached zone-cut delegation in memory (LRU-backed,
// like the latency table).  ds is nil for insecure delegations (authenticated
// no-DS denial).  Freshness is enforced lazily on read: an entry whose
// ts+ttl has passed is treated as absent.
type delegationEntry struct {
	zone    string
	parent  string
	nsNames []string
	addrs   []string // snapshot fallback when NS-address cache is cold
	ds      []*dns.DS
	ts      int64 // log.NowUnix() at store
	ttl     int   // min(NS, DS) TTL, floor 10s, cap 7d

	// refreshing CAS-guards the background refresh-ahead walk (one per
	// entry at a time); the flag lives on the entry, so a promoted/evicted
	// replacement starts unguarded.
	refreshing atomic.Bool
}

// fresh reports whether the entry has not yet expired (lazy expiry on read).
func (e *delegationEntry) fresh() bool {
	return e.ts+int64(e.ttl) > log.NowUnix()
}

// ancestorZones returns the ancestor zones of qname from deepest to shallowest,
// excluding the root zone.  "www.baidu.com." → ["www.baidu.com.", "baidu.com.",
// "com."]; "." → empty. The full qname is included so that a zone-cut cache hit
// for the qname itself works for non-parent-side types.  At most
// config.DefaultDelegationLookupZones entries are returned.
func ancestorZones(qname string) []string {
	// Canonical (lowercased): storeDelegation keys are canonical, so a
	// mixed-case/0x20-cased qname must not miss every delegation level and
	// re-walk from the root (RFC 4343 case-insensitivity).
	fq := zdnsutil.Canonical(dnsutil.Fqdn(qname))
	if fq == "." {
		return nil
	}
	// Split by dots: "www.baidu.com." → ["www", "baidu", "com"]
	labels := strings.Split(fq[:len(fq)-1], ".")
	if len(labels) == 0 {
		return nil
	}
	limit := min(len(labels), config.DefaultDelegationLookupZones)
	zones := make([]string, 0, limit)
	for i := range limit {
		zone := strings.Join(labels[i:], ".") + "."
		zones = append(zones, zone)
	}
	return zones
}

// parentSideType reports whether qtype belongs to the parent side of a zone
// cut per RFC 4035 §1.  DS, NSEC, and NSEC3 records are served by the parent
// zone, not the child.
func parentSideType(qtype uint16) bool {
	return qtype == dns.TypeDS || qtype == dns.TypeNSEC || qtype == dns.TypeNSEC3
}

// minDelegationTTL returns the minimum NS/DS TTL clamped to
// [DefaultTTL, DefaultMaxCacheableTTL]: zero/sub-floor record TTLs floor at
// DefaultTTL, so an all-zero referral caches briefly, never at the 7-day
// cap.  Mirrors cache.cacheTTL (cache/wire.go).
func minDelegationTTL(nsRecords []*dns.NS, dsRecords []*dns.DS) int {
	ttl := config.DefaultMaxCacheableTTL
	check := func(rrTTL uint32) {
		t := max(int(rrTTL), config.DefaultTTL) //nolint:gosec // G115: DNS TTLs fit in int
		ttl = min(ttl, t)
	}
	for _, ns := range nsRecords {
		check(ns.Header().TTL)
	}
	for _, ds := range dsRecords {
		check(ds.Header().TTL)
	}
	return ttl
}

// nsNamesFrom extracts the canonical NS target names from NS records.
func nsNamesFrom(nsRecords []*dns.NS) []string {
	names := make([]string, 0, len(nsRecords))
	for _, ns := range nsRecords {
		if ns.Ns != "" {
			names = append(names, zdnsutil.Canonical(ns.Ns))
		}
	}
	return names
}

// packDS packs DS records into a DNS message wire.  The result is nil when ds
// is empty (used as the insecure-delegation marker in the delegations table).
func packDS(ds []*dns.DS) []byte {
	if len(ds) == 0 {
		return nil
	}
	msg := &dns.Msg{}
	for _, d := range ds {
		msg.Answer = append(msg.Answer, d)
	}
	if err := msg.Pack(); err != nil {
		return nil
	}
	return msg.Data
}

// unpackDS unpacks DS records from a DNS message wire produced by packDS.
// Returns nil when wire is empty or unpacking fails (the insecure-delegation
// case).
func unpackDS(wire []byte) []*dns.DS {
	if len(wire) == 0 {
		return nil
	}
	msg := &dns.Msg{Data: wire}
	if err := msg.Unpack(); err != nil {
		return nil
	}
	var ds []*dns.DS
	for _, rr := range msg.Answer {
		if d, ok := rr.(*dns.DS); ok {
			ds = append(ds, d)
		}
	}
	return ds
}

// storeDelegation persists a zone-cut delegation discovered during a recursive
// walk.  Only verified delegations (secure DS verified, or authenticated
// no-DS) are stored; unverifiable and poisoned delegations are skipped.
func (r *Recursive) storeDelegation(zone, parent string, nsRecords []*dns.NS, addrs []string, chain *dnssecChain, verdict defense.Verdict) {
	if verdict == defense.VerdictPoisoned {
		return
	}
	if chain.dsPresentButUnverified {
		return
	}

	zone = zdnsutil.Canonical(zone)
	parent = zdnsutil.Canonical(parent)
	nsNames := nsNamesFrom(nsRecords)
	if len(nsNames) == 0 {
		return
	}

	r.delegations.Set(zone, &delegationEntry{
		zone:    zone,
		parent:  parent,
		nsNames: nsNames,
		addrs:   addrs,
		ds:      chain.childDS,
		ts:      log.NowUnix(),
		ttl:     minDelegationTTL(nsRecords, chain.childDS),
	})
}

// lookupDelegation searches for the deepest fresh delegation whose zone is an
// ancestor of (or equal to) qname.  Parent-side qtypes (DS, NSEC, NSEC3) skip
// a delegation whose zone matches the qname exactly, because the parent — not
// the child — is authoritative for those records (RFC 4035 §1).
//
// A memory miss falls back to the delegation spill tier, promoting the hit
// back into memory (which may itself evict the LRU tail — that delegation
// spills to disk in turn).
func (r *Recursive) lookupDelegation(qname string, qtype uint16) (*delegationEntry, bool) {
	zones := ancestorZones(qname)
	if len(zones) == 0 {
		return nil, false
	}

	// For parent-side qtypes (DS/NSEC/NSEC3) at the qname exactly, skip the
	// qname zone: zones[0] IS the canonical qname by construction
	// (ancestorZones), so the only gate is the qtype.
	if parentSideType(qtype) {
		zones = zones[1:]
		if len(zones) == 0 {
			return nil, false
		}
	}

	// Deepest fresh match wins — zones are walked deepest-first.
	for i, z := range zones {
		// A refresh walk's own (zone, NS) query at the entry's exact zone
		// must not serve on the entry being refreshed: applyDelegationStart
		// would start the walk at the entry's own authorities, the
		// authoritative NS answer would bypass the referral path and
		// storeDelegation, and the refresh would burn its budget while the
		// entry kept walking to the expiry cliff.  Ordinary (non-
		// refreshing) lookups still hit; deeper zones match at i > 0.
		atQname := i == 0
		if qtype == dns.TypeNS && atQname {
			if e, ok := r.delegations.Get(z); ok && e.fresh() && e.refreshing.Load() {
				continue
			}
		}
		if e, ok := r.delegations.Get(z); ok && e.fresh() {
			r.maybeRefreshDelegation(e)
			return e, true
		}
		if r.spill != nil {
			if e, ok := r.delegationFromSpill(z); ok && e.fresh() {
				// Promoted entries get the same refresh-ahead treatment as
				// memory hits — otherwise a cold promotion walks its
				// remaining TTL to the expiry cliff with no pre-warm.
				r.maybeRefreshDelegation(e)
				return e, true
			}
		}
	}
	return nil, false
}

// maybeRefreshDelegation spawns the background refresh-ahead walk for a
// delegation entering the last fraction of its TTL.  The walk re-queries the
// zone's NS type: the parent referral re-derives the NS RRset and DS chain,
// storeDelegation re-stores the entry with fresh ts/ttl, and the walk's NS
// resolution refreshes the address caches — while callers keep being served
// from the still-fresh entry.  Nothing stale is ever served: the walk only
// pre-warms the replacement before the expiry cliff.
func (r *Recursive) maybeRefreshDelegation(e *delegationEntry) {
	if r.ctx == nil {
		return
	}
	remaining := e.ts + int64(e.ttl) - log.NowUnix()
	if remaining <= 0 || remaining >= int64(e.ttl)/config.DefaultDelegationRefreshFraction {
		return
	}
	if !e.refreshing.CompareAndSwap(false, true) {
		return // a refresh walk is already running for this entry
	}
	// Global cap: a burst of expiring delegations must not multiply into a
	// refresh storm (each walk is a full NS resolution).
	if r.refreshInflight.Add(1) > config.DefaultDelegationRefreshMaxInflight {
		r.refreshInflight.Add(-1)
		e.refreshing.Store(false)
		return
	}
	zone := e.zone
	if log.IsDebug() {
		log.Debugf("RECURSION: delegation %s entering refresh window (remaining=%ds/%ds) — background re-validation",
			zone, remaining, e.ttl)
	}
	go func() {
		defer zdnsutil.HandlePanic("Delegation refresh")
		defer r.refreshInflight.Add(-1)
		defer e.refreshing.Store(false)
		ctx, cancel := context.WithTimeout(r.ctx, config.DefaultDelegationRefreshTimeout)
		defer cancel()
		// The NS-type query keeps lookupDelegation from short-circuiting on
		// this very entry (parent-side type skips the exact zone), so the
		// walk genuinely re-consults the parent.
		r.resolve(ctx, Question{Name: zone, Qtype: dns.TypeNS, Qclass: dns.ClassINET}, nil, 0, false, false)
	}()
}

// resolveDelegationAddrs resolves the NS names in a delegation record to
// "ip:port" addresses.  The NS-address cache is checked first (latency-sorted,
// probe-refreshed); the stored snapshot is used as a fallback when the cache
// is cold.
func (r *Recursive) resolveDelegationAddrs(record *delegationEntry) []string {
	var addrs []string
	covered := 0
	for _, nsName := range record.nsNames {
		cached := r.lookupNSAddrsFromCache(nsName, nil)
		if len(cached) > 0 {
			covered++
			// The stored NS list can repeat a name — appending per
			// occurrence double-counts its addresses and the delegation
			// start fans out duplicate workers to the same authority.
			for _, addr := range cached {
				if !slices.Contains(addrs, addr) {
					addrs = append(addrs, addr)
				}
			}
		}
	}
	// A partial cache hit must not shadow the stored snapshot: the walk
	// needs every address the delegation recorded, not only the NS names
	// that happen to be warm in the cache.
	if (len(record.nsNames) > 0 && covered == len(record.nsNames)) || len(record.addrs) == 0 {
		return addrs
	}
	return record.addrs
}

// applyDelegationStart seeds the walk state from a cached delegation record.
// The DNSSEC chain is rebuilt so that downstream validation proceeds exactly as
// if the walk had reached this zone organically.
func (r *Recursive) applyDelegationStart(nameservers *[]string, currentDomain *string, tldServers *[]string, chain *dnssecChain, record *delegationEntry) error {
	addrs := r.resolveDelegationAddrs(record)
	if len(addrs) == 0 {
		return fmt.Errorf("delegation %s: no addresses available", record.zone)
	}

	*nameservers = addrs
	*currentDomain = record.zone

	// Reconstruct the DNSSEC chain: the child DS was verified against the
	// parent's DNSKEYs during the original walk, so starting from this zone
	// is cryptographically equivalent to having walked there.
	// Only seed the DS — DNSKEYs are intentionally left nil so that the
	// first isDNSSECValid / ensureZoneDNSKEYs call queries the zone's
	// NS for fresh DNSKEYs and verifies them against the cached DS in-band.
	// Pre-seeding stale DNSKEYs from cache can produce false "bogus" errors
	// when the cached key tags don't match the answer's RRSIG.
	*chain = dnssecChain{childDS: record.ds, forceTCP: chain.forceTCP}

	// A single-label zone is a TLD — save its servers for the hijack probe.
	// For deeper cached delegations (e.g. google.com.), resolve the ancestor
	// TLD from the delegation cache so the overlapped TLD hijack probe still
	// runs when the walk jumps straight to the authoritative level.
	fqZone := dnsutil.Fqdn(record.zone)
	if dnsutil.Labels(fqZone) == 1 {
		*tldServers = addrs
	} else {
		*tldServers = r.lookupTLDServers(fqZone)
	}

	return nil
}

// lookupTLDServers returns the cached TLD nameserver addresses for the TLD
// ancestor of fqZone (e.g. "google.com." → "com."), or nil when poisonguard
// is disabled or the TLD delegation is not cached.
func (r *Recursive) lookupTLDServers(fqZone string) []string {
	if !r.poisonguard {
		return nil
	}
	trimmed := strings.TrimSuffix(fqZone, ".")
	idx := strings.LastIndexByte(trimmed, '.')
	if idx < 0 {
		return nil
	}
	tld := trimmed[idx+1:] + "."
	rec, ok := r.lookupDelegation(tld, dns.TypeA)
	if !ok {
		return nil
	}
	return r.resolveDelegationAddrs(rec)
}

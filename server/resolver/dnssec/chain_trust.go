// Building the chain of trust for one response (RFC 4035 §5): finding the
// zone cut, fetching and caching each delegation's DS and DNSKEY RRset, and
// the root keys every chain starts from.

package dnssec

import (
	"context"
	"fmt"
	"math"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func (v *chainValidation) buildChainOfTrust(zone string) ([]*dns.DNSKEY, error) {
	zone = dnsutil.Canonical(zone)
	// A signer name is a zone cut on every level below the trusted ancestor:
	// the DNSKEY prefetch of findZone can never be wasted here.
	found, keys, err := v.findZone(zone, true)
	if err != nil {
		return nil, err
	}
	if found != zone {
		return nil, fmt.Errorf("%w: %s is not a zone", ErrNoDNSKEY, zone)
	}
	return keys, nil
}

// findZone walks from the closest trusted ancestor down to name, returning the
// deepest signed zone at-or-above name with its verified keys.  prefetch
// starts each level's DNSKEY lookup beside its DS lookup — only for a signer
// name, where every level is a zone cut; a bare owner name may not be one,
// and the prefetch of a non-cut level would be a wasted lookup per unique
// name (every negative answer walks the qname's levels).
func (v *chainValidation) findZone(name string, prefetch bool) (zone string, keys []*dns.DNSKEY, err error) {
	name = dnsutil.Canonical(name)
	total := countLabels(name)

	// Start at the closest ancestor with cached verified keys, or the root.
	// The loop cannot fall through: at n == 0 zone reads "." and the root
	// branch breaks — an unreachable post-loop guard here would read as a
	// fail-closed trust check no test could reach.
	n := total
	for ; n >= 0; n-- {
		zone = lastNLabels(name, n)
		if keys = v.cv.ZoneKeys(zone); len(keys) > 0 {
			break
		}
		if zone == "." {
			if keys, err = v.rootZoneKeys(); err != nil {
				return "", nil, err
			}
			break
		}
	}

	for n++; n <= total; n++ {
		child := lastNLabels(name, n)
		// RFC 4035 §5.3.1 needs the DS only to choose which DNSKEY to trust;
		// the DNSKEY lookup depends on nothing but the zone name.  While the
		// DS lookup needs the network, the DNSKEY lookup runs beside it: one
		// round trip per delegation level instead of two.
		var keysInFlight <-chan keyFetchResult
		if prefetch && len(v.cv.ZoneKeys(child)) == 0 && !v.dsMemoized(child) {
			keysInFlight = v.startKeyFetch(child)
		}
		ds, insecure, err := v.lookupDS(child, keys)
		if err != nil {
			return "", nil, err
		}
		if insecure {
			return "", nil, fmt.Errorf("%w: %s", ErrInsecureDelegation, child)
		}
		if len(ds) == 0 {
			continue // not a zone cut
		}
		// Draft §8.2 downgrade guard bookkeeping: the authenticated DS
		// advertising ML-DSA-44 makes a valid algorithm-18 RRSIG mandatory
		// for anything this zone signs.
		if DSHasMLDSA44(ds) {
			v.dsAlg18[child] = true
		}
		zone = child
		if keys, err = v.childZoneKeys(zone, ds, keysInFlight); err != nil {
			return "", nil, err
		}
	}
	return zone, keys, nil
}

// dsMemoized reports whether the DS lookup for name needs no network.
func (v *chainValidation) dsMemoized(name string) bool {
	if _, ok := v.noDS[name]; ok {
		return true
	}
	_, ok := v.cv.cachedDS(name)
	return ok
}

// startKeyFetch begins the zone's DNSKEY lookup and returns the channel its
// single result arrives on.  The lookup is charged to the budget here, as
// childZoneKeys charges its own; a result the walk never adopts (an insecure
// delegation) is a lookup spent, never a lookup outside the budget.
func (v *chainValidation) startKeyFetch(zone string) <-chan keyFetchResult {
	ch := make(chan keyFetchResult, 1)
	if err := v.budget.spendLookup(); err != nil {
		ch <- keyFetchResult{err: err}
		return ch
	}
	go func() {
		var (
			fetch keyFetch
			err   error
		)
		defer func() {
			if r := recover(); r != nil {
				// A panicked lookup says nothing about the data — the
				// validator limit, never a bogus verdict.
				zdnsutil.LogPanic("DNSKEY prefetch", r)
				err = ErrLimitExceeded
			}
			ch <- keyFetchResult{fetch: fetch, err: err}
		}()
		fetch, err, _ = v.cv.keyFetchFlight.Do(v.ctx, v.scope+"|"+zone, func(ctx context.Context) (keyFetch, error) {
			rrset, sigs, _, err := v.fetchRaw(ctx, zone, dns.TypeDNSKEY)
			return keyFetch{rrset: rrset, sigs: sigs}, err
		})
		// The flight hands the SAME keyFetch value to every joiner (the
		// chain prefetch beside the main query is the common pair), and
		// every joiner then VERIFIES it: the fork's RRSIG.Verify
		// canonicalizes the RRset it verifies IN PLACE (it even assigns
		// sig.Hdr.Name from rrset[0]), so two joiners verifying one shared
		// rrset/sigs write-read race.  Clone per receiver — the fetch is
		// the cold path, one delegation change.
		if err == nil {
			fetch.rrset = zdnsutil.CloneRRs(fetch.rrset)
			fetch.sigs = cloneRRSIGs(fetch.sigs)
		}
	}()
	return ch
}

// cloneRRSIGs deep-copies a signature slice for the same reason
// startKeyFetch clones its rrset: Verify mutates the RRSIG's own header.
func cloneRRSIGs(sigs []*dns.RRSIG) []*dns.RRSIG {
	if len(sigs) == 0 {
		return nil
	}
	out := make([]*dns.RRSIG, len(sigs))
	for i, sig := range sigs {
		if sig != nil {
			out[i] = sig.Clone().(*dns.RRSIG)
		}
	}
	return out
}

func (v *chainValidation) rootZoneKeys() ([]*dns.DNSKEY, error) {
	if keys := v.cv.ZoneKeys("."); len(keys) > 0 {
		return keys, nil
	}
	if !v.cv.HasTrustAnchors() {
		if v.cv.TrustPointDeleted() {
			return nil, ErrTrustPointDeleted
		}
		return nil, ErrNoTrustAnchor
	}
	if err := v.budget.spendLookup(); err != nil {
		return nil, err
	}
	flightKey := v.scope + "|."
	keys, err, _ := v.cv.keyFlight.Do(v.ctx, flightKey, func(ctx context.Context) ([]*dns.DNSKEY, error) {
		if cached := v.cv.ZoneKeys("."); len(cached) > 0 {
			return cached, nil
		}
		rrset, sigs, _, err := v.fetchRaw(ctx, ".", dns.TypeDNSKEY)
		if err != nil {
			return nil, err
		}
		allKeys := extractUsableKeys(rrset)
		if len(allKeys) == 0 {
			return nil, fmt.Errorf("%w: no root DNSKEY", ErrNoDNSKEY)
		}
		trusted := v.cv.MatchingRootKeys(allKeys)
		if len(trusted) == 0 {
			return nil, fmt.Errorf("%w: root DNSKEY set does not match trust anchor", ErrDSMismatch)
		}
		if len(sigs) == 0 {
			return nil, fmt.Errorf("%w: no RRSIG covering root DNSKEY", ErrNoRRSIG)
		}
		if err := v.cv.verifyDNSKEYSetWithBudget(allKeys, trusted, sigs, v.budget); err != nil {
			return nil, err
		}
		v.cv.ObserveRootDNSKEY(allKeys, sigs, trusted)
		v.cv.CacheZoneKeys(".", allKeys, sigs)
		return allKeys, nil
	})
	return keys, err
}

// childZoneKeys returns the zone's verified DNSKEYs, fetching them through
// the shared flight — or adopting keysInFlight, the fetch startKeyFetch began
// beside the DS lookup (already charged, already deduplicated).
func (v *chainValidation) childZoneKeys(zone string, ds []*dns.DS, keysInFlight <-chan keyFetchResult) ([]*dns.DNSKEY, error) {
	if keys := v.cv.ZoneKeys(zone); len(keys) > 0 {
		return keys, nil
	}
	if keysInFlight != nil {
		res := <-keysInFlight
		if res.err != nil {
			return nil, res.err
		}
		keys, err := v.verifyZoneKeys(zone, ds, res.fetch.rrset, res.fetch.sigs)
		if err != nil {
			return nil, err
		}
		v.cv.CacheZoneKeysWithCap(zone, keys, res.fetch.sigs, MinDSTTL(ds))
		return keys, nil
	}
	if err := v.budget.spendLookup(); err != nil {
		return nil, err
	}
	flightKey := v.scope + "|" + zone
	keys, err, _ := v.cv.keyFlight.Do(v.ctx, flightKey, func(ctx context.Context) ([]*dns.DNSKEY, error) {
		if cached := v.cv.ZoneKeys(zone); len(cached) > 0 {
			return cached, nil
		}
		rrset, sigs, _, err := v.fetchRaw(ctx, zone, dns.TypeDNSKEY)
		if err != nil {
			return nil, err
		}
		keys, err := v.verifyZoneKeys(zone, ds, rrset, sigs)
		if err != nil {
			return nil, err
		}
		v.cv.CacheZoneKeysWithCap(zone, keys, sigs, MinDSTTL(ds))
		return keys, nil
	})
	return keys, err
}

// verifyZoneKeys matches the fetched DNSKEY RRset against its parent's DS and
// the RRset's own signatures — RFC 4035 §5.3.1's key selection, on data the
// caller fetched by either path.
func (v *chainValidation) verifyZoneKeys(zone string, ds []*dns.DS, rrset []dns.RR, sigs []*dns.RRSIG) ([]*dns.DNSKEY, error) {
	allKeys := extractUsableKeys(rrset)
	if len(allKeys) == 0 {
		return nil, fmt.Errorf("%w: no DNSKEY for %s", ErrNoDNSKEY, zone)
	}
	trusted, err := v.cv.verifyDelegationDSAll(ds, allKeys, v.budget)
	if err != nil {
		return nil, err
	}
	if len(sigs) == 0 {
		return nil, fmt.Errorf("%w: no RRSIG covering DNSKEY for %s", ErrNoRRSIG, zone)
	}
	if err := v.cv.verifyDNSKEYSetWithBudget(allKeys, trusted, sigs, v.budget); err != nil {
		return nil, err
	}
	return allKeys, nil
}

func (v *chainValidation) lookupDS(name string, parentKeys []*dns.DNSKEY) (ds []*dns.DS, insecure bool, err error) {
	if cached, ok := v.noDS[name]; ok {
		return nil, cached, nil
	}
	if entry, ok := v.cv.cachedDS(name); ok {
		return entry.ds, entry.insecure, nil
	}
	if err := v.budget.spendLookup(); err != nil {
		return nil, false, err
	}
	flightKey := v.scope + "|" + name
	res, err, _ := v.cv.dsFlight.Do(v.ctx, flightKey, func(ctx context.Context) (dsLookupResult, error) {
		if entry, ok := v.cv.cachedDS(name); ok {
			return dsLookupResult{ds: entry.ds, insecure: entry.insecure}, nil
		}
		rrset, sigs, ns, err := v.fetchRaw(ctx, name, dns.TypeDS)
		if err != nil {
			return dsLookupResult{}, err
		}
		if len(rrset) == 0 {
			ins, ttl, err := v.verifyDSDenial(ns, name, parentKeys)
			if err != nil {
				return dsLookupResult{}, err
			}
			v.cv.storeDS(name, nil, ins, ttl)
			return dsLookupResult{insecure: ins}, nil
		}
		if len(sigs) == 0 {
			return dsLookupResult{}, fmt.Errorf("%w: DS for %s", ErrNoRRSIG, name)
		}
		if !v.verifyAnyRRSIG(sigs, parentKeys, rrset) {
			if v.budget.cryptoOps <= 0 {
				return dsLookupResult{}, ErrLimitExceeded
			}
			return dsLookupResult{}, fmt.Errorf("%w: DS RRSIG for %s", ErrBogusSignature, name)
		}
		var supported []*dns.DS
		for _, rr := range rrset {
			if d, ok := rr.(*dns.DS); ok && isSupportedDS(d) {
				supported = append(supported, d)
			}
		}
		// RFC 4035 §5.2: a zone that only advertises unsupported DS algorithms
		// or digest types is treated as unsigned (insecure), not bogus.
		ins := len(supported) == 0
		ttl := min(minRRTTL(rrset), SigValidityCap(sigs))
		v.cv.storeDS(name, supported, ins, ttl)
		return dsLookupResult{ds: supported, insecure: ins}, nil
	})
	if err != nil {
		return nil, false, err
	}
	if len(res.ds) == 0 {
		v.noDS[name] = res.insecure
	}
	return res.ds, res.insecure, nil
}

func (c *CryptoValidator) cachedDS(name string) (dsCacheEntry, bool) {
	if c == nil || c.dsCache == nil {
		return dsCacheEntry{}, false
	}
	e, ok := c.dsCache.Get(name)
	if !ok {
		return dsCacheEntry{}, false
	}
	if log.NowUnix() < e.expiry {
		return e, true
	}
	c.dsCache.Delete(name)
	return dsCacheEntry{}, false
}

func (c *CryptoValidator) storeDS(name string, ds []*dns.DS, insecure bool, ttl uint32) {
	if c == nil || c.dsCache == nil || ttl == 0 {
		return
	}
	capped := min(int64(ttl), int64(config.DefaultDSCacheMaxTTL))
	if capped <= 0 {
		return
	}
	c.dsCache.Set(name, dsCacheEntry{
		ds:       ds,
		insecure: insecure,
		expiry:   log.NowUnix() + capped,
	})
}

func extractUsableKeys(rrset []dns.RR) []*dns.DNSKEY {
	var keys []*dns.DNSKEY
	for _, rr := range rrset {
		if k, ok := rr.(*dns.DNSKEY); ok && isUsableZoneKey(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// MinDSTTL returns the smallest DS TTL in the set — the parent-DS tightening
// of the RFC 4035 §5.3.3 zone-key cache cap, shared by the chain and walk
// cache writers.
func MinDSTTL(ds []*dns.DS) uint32 {
	var ttl uint32 = math.MaxUint32
	for _, d := range ds {
		if d != nil && d.Hdr.TTL < ttl {
			ttl = d.Hdr.TTL
		}
	}
	return ttl
}

func minRRTTL(rrs []dns.RR) uint32 {
	var ttl uint32 = math.MaxUint32
	for _, rr := range rrs {
		if rr != nil && rr.Header().TTL < ttl {
			ttl = rr.Header().TTL
		}
	}
	if ttl == math.MaxUint32 {
		return 0
	}
	return ttl
}

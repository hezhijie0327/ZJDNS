package dnssec

import (
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Record extraction helpers.

// cacheTypeZoneKeys namespaces the internal zone-key memo in the shared
// response cache.  It must never be a qtype a client can query: the memo
// entry is a key set, not an answer, and storing it under the client-visible
// (zone, TypeDNSKEY) key served DO=1 clients — and chained validators — a
// bare key set with no RRSIG to verify.
const cacheTypeZoneKeys uint16 = 65534 // TYPE65534, private use (RFC 6895 §4.1)

// CollectRRSIGs collects all RRSIG records from multiple RR slices.
func CollectRRSIGs(rrSets ...[]dns.RR) []*dns.RRSIG {
	total := 0
	for _, rrs := range rrSets {
		total += len(rrs)
	}
	sigs := make([]*dns.RRSIG, 0, total)
	for _, rrs := range rrSets {
		for _, rr := range rrs {
			if rrsig, ok := rr.(*dns.RRSIG); ok {
				sigs = append(sigs, rrsig)
			}
		}
	}
	return sigs
}

// FindRRSIGs filters RRSIG records by owner name and type covered.
func FindRRSIGs(sigs []*dns.RRSIG, ownerName string, typeCovered uint16) []*dns.RRSIG {
	if len(sigs) == 0 {
		return nil
	}
	// ownerName is already canonical from the DNS wire / resolver pipeline.
	var result []*dns.RRSIG
	for _, rrsig := range sigs {
		if rrsig == nil {
			continue
		}
		// DNS-aware name equality (RFC 4343): presentation-form strings that
		// are identical per RFC 4034 §6.1 (escapes, trailing dot, case) must
		// match; EqualFold would drop valid RRSIGs.
		if rrsig.TypeCovered == typeCovered && dns.EqualName(rrsig.Header().Name, ownerName) {
			result = append(result, rrsig)
		}
	}
	return result
}

// FindDNSKEYs extracts DNSKEY records from an RR slice.
func FindDNSKEYs(rrs []dns.RR) []*dns.DNSKEY {
	var keys []*dns.DNSKEY
	for _, rr := range rrs {
		if dnskey, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, dnskey)
		}
	}
	return keys
}

// FindDS extracts DS records from an RR slice.
func FindDS(rrs []dns.RR) []*dns.DS {
	var records []*dns.DS
	for _, rr := range rrs {
		if ds, ok := rr.(*dns.DS); ok {
			records = append(records, ds)
		}
	}
	return records
}

// FindCDS extracts CDS records from an RR slice (RFC 7344).
// CDS has the same wire format as DS but is a distinct RR type.
func FindCDS(rrs []dns.RR) []*dns.CDS {
	var records []*dns.CDS
	for _, rr := range rrs {
		if cds, ok := rr.(*dns.CDS); ok {
			records = append(records, cds)
		}
	}
	return records
}

// FindCDNSKEY extracts CDNSKEY records from an RR slice (RFC 7344).
// CDNSKEY embeds DNSKEY — same wire format but distinct RR type.
func FindCDNSKEY(rrs []dns.RR) []*dns.CDNSKEY {
	var records []*dns.CDNSKEY
	for _, rr := range rrs {
		if cdnskey, ok := rr.(*dns.CDNSKEY); ok {
			records = append(records, cdnskey)
		}
	}
	return records
}

// findNSEC extracts NSEC records from an RR slice.
func findNSEC(rrs []dns.RR) []*dns.NSEC {
	var records []*dns.NSEC
	for _, rr := range rrs {
		if nsec, ok := rr.(*dns.NSEC); ok {
			records = append(records, nsec)
		}
	}
	return records
}

// findNSEC3 extracts NSEC3 records from an RR slice.
func findNSEC3(rrs []dns.RR) []*dns.NSEC3 {
	var records []*dns.NSEC3
	for _, rr := range rrs {
		if nsec3, ok := rr.(*dns.NSEC3); ok {
			records = append(records, nsec3)
		}
	}
	return records
}

// DNS canonical ordering (RFC 4034 §6.1).

// isDomainInRange checks whether a domain falls within an NSEC coverage range.
func isDomainInRange(name, lower, upper string) bool {
	return zdnsutil.DomainInRange(name, lower, upper)
}

// Key caching helpers.

// CacheZoneKeys stores verified DNSKEYs for a zone in the unified cache.
// The covering RRSIGs' remaining validity caps the stored TTL per RFC 4035
// §5.3.3 — a key must never be trusted past the expiration of the signature
// that authenticated it.
func (c *CryptoValidator) CacheZoneKeys(zone string, keys []*dns.DNSKEY, sigs []*dns.RRSIG) {
	c.CacheZoneKeysWithCap(zone, keys, sigs, ^uint32(0))
}

// CacheZoneKeysWithCap stores verified DNSKEYs with an additional upper TTL
// cap (e.g. the authenticating parent DS RRset TTL per RFC 4035 §5.3.3).
func (c *CryptoValidator) CacheZoneKeysWithCap(zone string, keys []*dns.DNSKEY, sigs []*dns.RRSIG, extraCap uint32) {
	if c == nil || len(keys) == 0 {
		return
	}
	zone = dnsutil.Canonical(zone)

	sigCap := SigValidityCap(sigs)
	// The keys are shared read-only — clone with the capped TTL for storage
	// only; the zoneKeyMemo keeps the originals for in-memory verification.
	rrKeys := make([]dns.RR, 0, len(keys))
	minTTL := -1
	for _, k := range keys {
		if k == nil {
			continue
		}
		ttl := min(k.Hdr.TTL, sigCap, extraCap)
		stored := *k
		stored.Hdr.TTL = ttl
		rrKeys = append(rrKeys, &stored)
		if ttl > 0 && (minTTL < 0 || int(ttl) < minTTL) {
			minTTL = int(ttl)
		}
	}
	if c.cache != nil && len(rrKeys) > 0 {
		// The entry shares its cache key with a client's "<zone> DNSKEY"
		// query, so it must be a verifiable answer — the key set plus the
		// RRSIGs that authenticated it, under the same §5.3.3 caps.
		// Storing the bare RRset served DO=1 clients (and chained
		// validators) a key set no one could verify; without signatures
		// at hand the entry stays a memory-only memo.
		answer := make([]dns.RR, 0, len(rrKeys)+len(sigs))
		answer = append(answer, rrKeys...)
		for _, sig := range sigs {
			if sig == nil {
				continue
			}
			stored := *sig
			stored.Hdr.TTL = min(sig.Hdr.TTL, sigCap, extraCap)
			answer = append(answer, &stored)
		}
		c.cache.Set(zone, cacheTypeZoneKeys, dns.ClassINET, nil, answer, nil, nil, true, 0)
	}
	// Memoise the unpacked form alongside the raw cache entry so hits skip
	// the Unpack + filter round trip entirely — bounded by the same capped
	// TTL as the cache entry.
	if c.zoneKeyMemo != nil && minTTL > 0 {
		c.zoneKeyMemo.Set(zone, zoneKeyMemoEntry{keys: keys, expiry: log.NowUnix() + int64(minTTL)})
	}
}

// SigValidityCap returns the largest TTL allowed for a key by the remaining
// validity of the RRSIGs covering it (RFC 4035 §5.3.3). Unbounded when no
// signature covers the key.
func SigValidityCap(sigs []*dns.RRSIG) uint32 {
	now := uint32(log.NowUnix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	minRemaining := ^uint32(0)
	for _, sig := range sigs {
		if sig == nil {
			continue
		}
		remaining := sig.Expiration - now
		if serialLess(remaining, 1<<31) && remaining < minRemaining { //nolint:gosec // G115: RFC 1982 arithmetic
			minRemaining = remaining
		}
		// RFC 4035 §5.3.3: the validated TTL MUST not exceed the RRSIG's
		// Original TTL — Original TTL 0 is a legal value (TTL-0 RRsets), not
		// an unset marker, and 0 already means "don't store" in the callers.
		if sig.OrigTTL < minRemaining {
			minRemaining = sig.OrigTTL
		}
	}
	if minRemaining == ^uint32(0) {
		return ^uint32(0)
	}
	return minRemaining
}

// ZoneKeys retrieves cached verified DNSKEYs for a zone.  The unpacked key
// set is memoised until its cache TTL elapses — the raw-cache path re-Unpacked
// and re-filtered the RR set on every call (per delegation change, per walk).
// The returned keys are SHARED read-only: callers must not mutate them.
func (c *CryptoValidator) ZoneKeys(zone string) []*dns.DNSKEY {
	if c == nil {
		return nil
	}
	zone = dnsutil.Canonical(zone)

	if c.zoneKeyMemo != nil {
		if e, ok := c.zoneKeyMemo.Get(zone); ok {
			if log.NowUnix() < e.expiry {
				return e.keys
			}
			c.zoneKeyMemo.Delete(zone)
		}
	}
	if c.cache == nil {
		return nil
	}

	cachedEntry, found, expired := c.cache.Get(zone, cacheTypeZoneKeys, dns.ClassINET, nil)
	if !found || cachedEntry == nil {
		return nil
	}
	if expired {
		// An expired hit still owns pooled resources — return them.
		cachedEntry.ReleaseOffsets()
		pool.ReleaseWire(cachedEntry.ResponseWire)
		return nil
	}
	// cache.Get returns a pool-owned TTLOffsets slice and a pooled
	// response-wire copy — release both on every exit path, or every DNSKEY
	// cache hit (a per-delegation-change hot path) leaks them to the GC.
	// The unpacked keys own their data, so releasing before the memo Set is
	// safe.
	defer cachedEntry.ReleaseOffsets()
	defer pool.ReleaseWire(cachedEntry.ResponseWire)
	// _ = error: an unpack failure leaves Answer nil — treated as a miss.
	_ = cachedEntry.Unpack()

	records := zdnsutil.ProcessRecords(cachedEntry.Answer, 0, false, true)
	keys := FindDNSKEYs(records)
	if c.zoneKeyMemo != nil && len(keys) > 0 {
		remaining := cachedEntry.TTL - int(log.NowUnix()-cachedEntry.Timestamp)
		if remaining > 0 {
			c.zoneKeyMemo.Set(zone, zoneKeyMemoEntry{keys: keys, expiry: log.NowUnix() + int64(remaining)})
		}
	}
	return keys
}

package dnssec

import (
	"context"
	"errors"
	"fmt"
	"math"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// LookupFunc resolves an auxiliary DNSSEC query (DS or DNSKEY) against the
// upstream being validated. Callers must set DO=1 and CD=1 on the wire.
type LookupFunc func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)

// ChainStatus classifies the outcome of full chain-of-trust validation for one
// DNS response message.
type ChainStatus uint8

// ChainResult carries the full cryptographic validation verdict for a response,
// including RFC 8914 EDE classification, RFC 6840 §3.1 bad-cache identity, and
// RRSIG-verified denial records for RFC 8198 aggressive negative caching.
type ChainResult struct {
	Status       ChainStatus
	ADSuppressed bool
	DenialProof  []dns.RR
	EDECode      uint16
	Signer       string
	KeyTag       uint16
	Err          error
}

type chainValidation struct {
	cv       *CryptoValidator
	ctx      context.Context
	scope    string
	lookup   LookupFunc
	budget   *workBudget
	ns       []dns.RR
	nsRRsets map[rrsetKey][]dns.RR
	nsSigs   map[rrsetKey][]*dns.RRSIG
	signers  map[rrsetKey]string
	noDS     map[string]bool

	lastSigner string
	lastKeyTag uint16
}

// keyFetchResult is one started DNSKEY fetch's outcome, delivered exactly
// once on its channel.
type keyFetchResult struct {
	fetch keyFetch
	err   error
}

// EDEZJDNSValidationLimit is the ZJDNS private-use EDE (RFC 8914 §5.2
// reserved range) reported when a response's local validation gives up on
// its work budget or wall-clock deadline — a limit of the validator, never
// a verdict about the data.  Sits next to edns.EDEZJDNSFallback (65280) in
// the same private block; defined here so the mapping stays beside
// ErrorToEDE.
const EDEZJDNSValidationLimit uint16 = 65281

const (
	// ChainSkipped means the response is outside DNSSEC validation scope (e.g.
	// non-IN class, QTYPE=RRSIG, or rcodes other than NOERROR/NXDOMAIN).
	ChainSkipped ChainStatus = iota
	// ChainSecure means every answer RRset and/or denial of existence is
	// cryptographically authenticated from a root trust anchor.
	ChainSecure
	// ChainInsecure means the response (or part of it) belongs to a provably
	// unsigned delegation (authenticated no-DS proof or unsupported algorithm
	// downgrade per RFC 4035 §5.2) with no bogus RRsets.
	ChainInsecure
	// ChainBogus means cryptographic validation failed (invalid/expired/missing
	// signature, unproven denial, DS mismatch, or work limit exceeded).
	ChainBogus
)

// ErrorToEDE maps a DNSSEC validation error to its RFC 8914 Extended DNS Error
// info code.
func ErrorToEDE(err error) uint16 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrSignatureExpired):
		return dns.ExtendedErrorSignatureExpired
	case errors.Is(err, ErrSignatureNotYet):
		return dns.ExtendedErrorSignatureNotYetValid
	case errors.Is(err, ErrUnsupportedAlgorithm):
		return dns.ExtendedErrorUnsupportedDNSKEYAlgorithm
	case errors.Is(err, ErrUnsupportedDigest):
		return dns.ExtendedErrorUnsupportedDSDigestType
	case errors.Is(err, ErrNoZoneKeyBit):
		return dns.ExtendedErrorNoZoneKeyBitSet
	case errors.Is(err, ErrMissingNSEC), errors.Is(err, ErrWildcardUnproven):
		return dns.ExtendedErrorNSECMissing
	case errors.Is(err, ErrMissingRRSIG), errors.Is(err, ErrNoRRSIG):
		return dns.ExtendedErrorRRSIGsMissing
	case errors.Is(err, ErrNoDNSKEY), errors.Is(err, ErrNoTrustAnchor):
		return dns.ExtendedErrorDNSKEYMissing
	case errors.Is(err, ErrUnsupportedNSEC3Iterations):
		return dns.ExtendedErrorUnsupportedNSEC3IterValue
	case errors.Is(err, ErrLimitExceeded), errors.Is(err, ErrValidationDeadline):
		// A validator resource limit — the work budget or the wall-clock
		// deadline — says nothing about the data.  RFC 8914 has no assigned
		// code for it and DNSSEC Bogus (6) would misreport a verdict the
		// validator never reached, so the ZJDNS private-use range carries it
		// (EDEZJDNSValidationLimit, RFC 8914 §5.2).
		return EDEZJDNSValidationLimit
	default:
		return dns.ExtendedErrorDNSBogus
	}
}

// ValidationEDE reports whether an EDE info-code is a DNSSEC validation
// verdict — a code ErrorToEDE produces that condemns the data.  The
// validation-limit code is excluded: it says the validator gave up, not
// that the data is bad.  Resolution failures carry their EDE in the same
// QueryResult field (a lame delegation's No Reachable Authority, an
// upstream's own code on a failed query), so "an EDE is set" is not
// "validation failed" — the stats journal classifies bogus by this
// predicate.
func ValidationEDE(code uint16) bool {
	switch code {
	case
		dns.ExtendedErrorUnsupportedDNSKEYAlgorithm,
		dns.ExtendedErrorUnsupportedDSDigestType,
		dns.ExtendedErrorDNSBogus,
		dns.ExtendedErrorSignatureExpired,
		dns.ExtendedErrorSignatureNotYetValid,
		dns.ExtendedErrorDNSKEYMissing,
		dns.ExtendedErrorRRSIGsMissing,
		dns.ExtendedErrorNoZoneKeyBitSet,
		dns.ExtendedErrorNSECMissing,
		dns.ExtendedErrorUnsupportedNSEC3IterValue:
		return true
	}
	return false
}

// ValidateResponse validates a complete DNS response message from a forwarding
// upstream against the loaded root trust anchors by resolving auxiliary DS and
// DNSKEY records via lookup.
//
// On ChainSecure, TTLs are capped per RFC 4035 §5.3.3, resp.Ns is stripped to
// authenticated records only, and RRSIG-verified NSEC/NSEC3 records are
// returned in DenialProof for RFC 8198 aggressive negative caching.
func (c *CryptoValidator) ValidateResponse(ctx context.Context, resp *dns.Msg, scope string, lookup LookupFunc) ChainResult {
	if c == nil || !c.HasTrustAnchors() {
		if c.TrustPointDeleted() {
			// RFC 5011 §5: every tracked root anchor revoked or removed —
			// the trust point is deleted and, having no superior, the zone
			// reads insecure (fail-open by RFC, and honest: no cryptography
			// was attempted, so this must not carry a validation-verdict EDE).
			return ChainResult{Status: ChainInsecure, Err: ErrTrustPointDeleted}
		}
		return ChainResult{
			Status:  ChainBogus,
			EDECode: dns.ExtendedErrorDNSKEYMissing,
			Err:     ErrNoTrustAnchor,
		}
	}
	if resp == nil || len(resp.Question) == 0 {
		return ChainResult{
			Status:  ChainBogus,
			EDECode: dns.ExtendedErrorDNSBogus,
			Err:     fmt.Errorf("%w: response has no question", ErrMissingNSEC),
		}
	}

	qname := dnsutil.Canonical(resp.Question[0].Header().Name)
	qtype := dns.RRToType(resp.Question[0])
	qclass := resp.Question[0].Header().Class

	// RRSIGs are not signed themselves; non-IN classes (e.g. CHAOS) and rcodes
	// other than NOERROR/NXDOMAIN are not validated.
	if (resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError) ||
		qtype == dns.TypeRRSIG || qclass != dns.ClassINET {
		return ChainResult{Status: ChainSkipped}
	}

	// Truncated responses carry partial RRsets and cannot be authenticated.
	if resp.Truncated {
		return ChainResult{
			Status:  ChainBogus,
			EDECode: dns.ExtendedErrorDNSBogus,
			Signer:  qname,
			Err:     fmt.Errorf("%w: truncated response for %s", ErrBogusSignature, qname),
		}
	}

	nsRRsets, nsSigs := groupSection(resp.Ns)
	// Wall-clock deadline for the whole validation (RFC 1035 §7.3.1 spirit of
	// bounded work): without it an attacker replaying genuinely-signed deep
	// delegation chains sustains the walk at up to
	// DefaultMaxDNSSECLookups × DefaultDNSQueryTimeout per client datagram.
	// Derived from the caller's context — a shorter caller deadline binds
	// tighter (context.WithTimeout takes the minimum).
	vctx, cancel := context.WithTimeout(ctx, config.DefaultDNSSECValidationTimeout)
	defer cancel()
	val := &chainValidation{
		cv:       c,
		ctx:      vctx,
		scope:    scope,
		lookup:   lookup,
		budget:   newWorkBudget(),
		ns:       resp.Ns,
		nsRRsets: nsRRsets,
		nsSigs:   nsSigs,
		noDS:     make(map[string]bool),
	}

	ansRRsets, ansSigs := groupSection(resp.Answer)
	// Also inspect Extra for detached RRSIGs (non-standard, matching
	// CryptoValidator.isAnswerSectionValid).
	if len(resp.Extra) > 0 {
		_, extraSigs := groupSection(resp.Extra)
		for k, s := range extraSigs {
			if _, ok := ansRRsets[k]; ok {
				ansSigs[k] = append(ansSigs[k], s...)
			}
		}
	}

	targetName, answered, synthesized := followAnswerAliases(ansRRsets, qname, qtype)

	// An insecure RRset must not hide a bogus one: validate every answer RRset
	// before accepting an insecure verdict.
	var insecureErr error
	var adSuppressed bool
	for key, rrset := range ansRRsets {
		if synthesized[key] {
			continue
		}
		optOut, err := val.validateAnswerRRset(key, rrset, ansSigs[key])
		switch {
		case errors.Is(err, ErrInsecureDelegation):
			insecureErr = err
		case err != nil:
			return val.bogusResult(err, key.name)
		case optOut:
			adSuppressed = true
		}
	}

	var denialProof []dns.RR
	if !answered || resp.Rcode == dns.RcodeNameError {
		optOut, proof, err := val.validateDenial(targetName, qtype, resp.Rcode)
		switch {
		case errors.Is(err, ErrInsecureDelegation):
			insecureErr = err
		case err != nil:
			return val.bogusResult(err, targetName)
		default:
			if optOut {
				adSuppressed = true
			}
			denialProof = proof
		}
	}

	if insecureErr != nil {
		return ChainResult{Status: ChainInsecure, Err: insecureErr}
	}

	// Harvest verified NSEC/NSEC3 from Authority (e.g. wildcard proofs) when the
	// positive path didn't already populate denialProof.
	if len(denialProof) == 0 && len(resp.Ns) > 0 {
		denialProof = val.verifiedDenialRRs()
	}

	// RFC 4035 §5.3.3 TTL capping and authority sanitization: strip any
	// unauthenticated authority records before asserting AD.
	CapValidatedTTL(resp.Answer, resp.Ns, resp.Extra)
	resp.Ns = val.authenticatedNs()

	return ChainResult{
		Status:       ChainSecure,
		ADSuppressed: adSuppressed,
		DenialProof:  denialProof,
	}
}

func (v *chainValidation) bogusResult(err error, fallbackSigner string) ChainResult {
	if errors.Is(err, ErrTrustPointDeleted) {
		// RFC 5011 §5 — a chain failure caused by the deleted root trust
		// point is an insecure verdict, not a data verdict.
		return ChainResult{Status: ChainInsecure, Err: err}
	}
	signer := v.lastSigner
	if signer == "" {
		signer = dnsutil.Canonical(dnsutil.Fqdn(fallbackSigner))
	}
	return ChainResult{
		Status:  ChainBogus,
		EDECode: ErrorToEDE(err),
		Signer:  signer,
		KeyTag:  v.lastKeyTag,
		Err:     err,
	}
}

func (v *chainValidation) validateAnswerRRset(key rrsetKey, rrset []dns.RR, sigs []*dns.RRSIG) (optOut bool, err error) {
	if len(sigs) > 0 {
		sig, err := v.verifyRRset(rrset, sigs)
		if err != nil {
			return false, err
		}
		if isWildcardExpansion(sig) {
			return v.validateWildcard(sig)
		}
		return false, nil
	}
	if _, _, err := v.findZone(key.name, false); err != nil {
		return false, err
	}
	return false, fmt.Errorf("%w: %s/%s", ErrMissingRRSIG, key.name, dns.TypeToString[key.rrtype])
}

func (v *chainValidation) verifyRRset(rrset []dns.RR, sigs []*dns.RRSIG) (*dns.RRSIG, error) {
	if len(rrset) == 0 {
		return nil, ErrBogusSignature
	}
	owner := dnsutil.Canonical(rrset[0].Header().Name)
	lastErr := ErrNoRRSIG
	for _, sig := range sigs {
		if sig == nil {
			continue
		}
		signer := dnsutil.Canonical(sig.SignerName)
		v.lastSigner = signer
		v.lastKeyTag = sig.KeyTag
		if !isSubDomain(signer, owner) {
			lastErr = fmt.Errorf("%w: %s cannot sign %s", ErrSignerOutOfBailiwick, signer, owner)
			continue
		}
		keys, err := v.buildChainOfTrust(signer)
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrLimitExceeded) {
				return nil, err
			}
			continue
		}
		if err := v.verifyRRSIG(sig, keys, rrset); err != nil {
			lastErr = err
			if errors.Is(err, ErrLimitExceeded) {
				return nil, err
			}
			continue
		}
		return sig, nil
	}
	return nil, lastErr
}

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
	if n < 0 {
		return "", nil, ErrNoTrustAnchor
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
	}()
	return ch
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
		v.cv.CacheZoneKeysWithCap(zone, keys, res.fetch.sigs, minDSTTL(ds))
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
		v.cv.CacheZoneKeysWithCap(zone, keys, sigs, minDSTTL(ds))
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

func (v *chainValidation) fetchRaw(ctx context.Context, name string, qtype uint16) (rrset []dns.RR, sigs []*dns.RRSIG, ns []dns.RR, err error) {
	if v.lookup == nil {
		return nil, nil, nil, fmt.Errorf("%w: no lookup callback for %s/%s", ErrNoDNSKEY, name, dns.TypeToString[qtype])
	}
	resp, err := v.lookup(ctx, name, qtype)
	if err != nil {
		// A lookup aborted by the validation deadline (the budget ctx or the
		// caller's own) is a validator limit, not evidence about the data —
		// report the sentinel so it never reads as a bogus verdict.
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, nil, nil, ErrValidationDeadline
		}
		return nil, nil, nil, fmt.Errorf("lookup %s %s failed: %w", name, dns.TypeToString[qtype], err)
	}
	if resp == nil {
		return nil, nil, nil, fmt.Errorf("lookup %s %s failed: empty response", name, dns.TypeToString[qtype])
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil, nil, nil, fmt.Errorf("lookup %s %s failed: rcode=%s", name, dns.TypeToString[qtype], dns.RcodeToString[resp.Rcode])
	}
	rrsets, allSigs := groupSection(resp.Answer)
	key := rrsetKey{name: dnsutil.Canonical(name), rrtype: qtype}
	return rrsets[key], allSigs[key], resp.Ns, nil
}

func (v *chainValidation) verifyRRSIG(sig *dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR) error {
	if err := v.budget.spendCrypto(); err != nil {
		return err
	}
	var matching []*dns.DNSKEY
	for _, k := range keys {
		if isUsableZoneKey(k) && k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
			matching = append(matching, k)
		}
	}
	if len(matching) == 0 {
		return fmt.Errorf("%w: tag=%d alg=%d", ErrNoDNSKEY, sig.KeyTag, sig.Algorithm)
	}
	var lastErr error
	for _, k := range matching {
		if err := v.budget.spendCrypto(); err != nil {
			return err
		}
		if lastErr = v.cv.VerifyRRset(rrset, sig, k); lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, ErrSignatureExpired) || errors.Is(lastErr, ErrSignatureNotYet) ||
			errors.Is(lastErr, ErrUnsupportedAlgorithm) {
			return lastErr
		}
	}
	return lastErr
}

func (v *chainValidation) verifyAnyRRSIG(sigs []*dns.RRSIG, keys []*dns.DNSKEY, rrset []dns.RR) bool {
	for _, sig := range sigs {
		if sig == nil || isWildcardExpansion(sig) {
			continue
		}
		if v.verifyRRSIG(sig, keys, rrset) == nil {
			return true
		}
		if v.budget.cryptoOps <= 0 {
			return false
		}
	}
	return false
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

func minDSTTL(ds []*dns.DS) uint32 {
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

// followAnswerAliases walks CNAME/DNAME redirections starting from qname,
// reporting the terminal name, whether qtype was answered at that name, and
// any CNAME RRsets synthesized from a DNAME in the same answer section
// (RFC 6672 §5.3.1).
func followAnswerAliases(rrsets map[rrsetKey][]dns.RR, qname string, qtype uint16) (name string, answered bool, synthesized map[rrsetKey]bool) {
	name = dnsutil.Canonical(qname)
	synthesized = make(map[rrsetKey]bool)

	for range len(rrsets) + 1 {
		var target string
		ck := rrsetKey{name: name, rrtype: dns.TypeCNAME}
		cname := rrsets[ck]
		if len(cname) > 0 {
			if c, ok := cname[0].(*dns.CNAME); ok {
				target = dnsutil.Canonical(c.Target)
			}
		}
		if t, ok := dnameSubstitutionTarget(rrsets, name); ok {
			if len(cname) == 1 && target == t {
				synthesized[ck] = true
			}
			target = t
		}
		if hasAnswerRRset(rrsets, name, qtype) {
			return name, true, synthesized
		}
		if target == "" {
			break
		}
		name = target
	}
	return name, false, synthesized
}

func hasAnswerRRset(rrsets map[rrsetKey][]dns.RR, name string, rrtype uint16) bool {
	if rrtype != dns.TypeANY {
		return len(rrsets[rrsetKey{name: name, rrtype: rrtype}]) > 0
	}
	for k := range rrsets {
		if k.name == name {
			return true
		}
	}
	return false
}

func keyOfRR(rr dns.RR) rrsetKey {
	if sig, ok := rr.(*dns.RRSIG); ok {
		return rrsetKey{name: dnsutil.Canonical(sig.Header().Name), rrtype: sig.TypeCovered}
	}
	return rrsetKey{name: dnsutil.Canonical(rr.Header().Name), rrtype: dns.RRToType(rr)}
}

func groupSection(section []dns.RR) (rrsets map[rrsetKey][]dns.RR, sigs map[rrsetKey][]*dns.RRSIG) {
	rrsets = make(map[rrsetKey][]dns.RR)
	sigs = make(map[rrsetKey][]*dns.RRSIG)
	for _, rr := range section {
		if rr == nil {
			continue
		}
		key := keyOfRR(rr)
		if sig, ok := rr.(*dns.RRSIG); ok {
			sigs[key] = append(sigs[key], sig)
		} else {
			rrsets[key] = append(rrsets[key], rr)
		}
	}
	return rrsets, sigs
}

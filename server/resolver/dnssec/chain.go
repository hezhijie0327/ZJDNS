package dnssec

import (
	"context"
	"errors"
	"fmt"
	"zjdns/config"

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
	dsAlg18  map[string]bool // zones whose authenticated DS advertises ML-DSA-44 (draft §8.2)

	lastSigner string
	lastKeyTag uint16
}

// keyFetchResult is one started DNSKEY fetch's outcome, delivered exactly
// once on its channel.
type keyFetchResult struct {
	fetch keyFetch
	err   error
}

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
		dsAlg18:  make(map[string]bool),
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
	var firstValid *dns.RRSIG
	var firstValidSigner string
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
		if sig.Algorithm == dns.MLDSA44 {
			// The strongest advertised path — nothing to trade down for.
			return sig, nil
		}
		// A weaker algorithm verified: keep scanning for an ML-DSA-44
		// signature before accepting it — draft §8.2 downgrade protection
		// prefers the advertised PQ path when both are offered.
		if firstValid == nil {
			firstValid, firstValidSigner = sig, signer
		}
	}
	// The main loop above has already attempted every RRSIG including the
	// ML-DSA-44 ones (verification is deterministic — a post-loop re-attempt
	// of the first alg-18 signature could only reproduce its failure, at
	// one PQ verification and two budget units per attacker-crafted
	// corrupt-sig-plus-valid-classical response).
	if firstValid != nil {
		// Draft §8.2: the DS advertising ML-DSA-44 while a weaker signature
		// carries the data is the downgrade shape — reject instead of the
		// RFC 6840 §5.11 any-valid-path acceptance.
		if v.mldsaAdvertised(firstValidSigner) {
			return nil, fmt.Errorf("%w: %s", ErrMLDSADowngrade, firstValidSigner)
		}
		return firstValid, nil
	}
	return nil, lastErr
}

// mldsaAdvertised reports whether the zone's authenticated DS (fetched
// during this validation, or memoized from a previous one) advertises
// ML-DSA-44 — draft §8.2's "availability is advertised in the zone's DS
// RRset".
func (v *chainValidation) mldsaAdvertised(zone string) bool {
	if v.dsAlg18[zone] {
		return true
	}
	if e, ok := v.cv.cachedDS(zone); ok && DSHasMLDSA44(e.ds) {
		return true
	}
	return false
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
		// Every other lookup failure is a transport problem — the evidence
		// was never obtained, which condemns nothing: wrap the sentinel so
		// ErrorToEDE maps it to the private-use limit code, never Bogus.
		return nil, nil, nil, fmt.Errorf("lookup %s %s failed: %w", name, dns.TypeToString[qtype], errors.Join(ErrLookupUnavailable, err))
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
	// Each RRset averages two members (the RRset plus its covering RRSIG),
	// so section/2 sizes both maps past the rehash region.
	rrsets = make(map[rrsetKey][]dns.RR, len(section)/2)
	sigs = make(map[rrsetKey][]*dns.RRSIG, len(section)/2)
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

// WarmRootKeys pre-fetches and verifies the root DNSKEY set through the
// given lookup.  The cold-start path otherwise pays the fetch — on real
// networks a UDP truncation plus a TCP fallback, ~2 s against a distant
// upstream — inside the FIRST signed query.  Best-effort: called from the
// resolver's background warm-up, a failure is non-fatal (the first query
// re-runs the fetch through the same singleflight).
func (c *CryptoValidator) WarmRootKeys(ctx context.Context, scope string, lookup LookupFunc) error {
	if c == nil || !c.HasTrustAnchors() {
		return nil
	}
	if keys := c.ZoneKeys("."); len(keys) > 0 {
		return nil // memoized (in-memory or a state-file restore)
	}
	vctx, cancel := context.WithTimeout(ctx, config.DefaultDNSSECValidationTimeout)
	defer cancel()
	val := &chainValidation{
		cv:      c,
		ctx:     vctx,
		scope:   scope,
		lookup:  lookup,
		budget:  newWorkBudget(),
		noDS:    make(map[string]bool),
		dsAlg18: make(map[string]bool),
	}
	_, err := val.rootZoneKeys()
	return err
}

// WarmChain pre-runs the chain walk for the query's parent zone while the
// main query is still in flight — the cold forward validation otherwise
// pays its serial DS/DNSKEY fetches AFTER the answer arrives, so every
// signed zone costs its delegation depth in additional round trips.  The
// prefetch runs findZone over the parent zone only: its fetch set is a
// subset of the winning validation's own walk (the qname's own level is
// left to the validator — for host names it is a denial, never fetched),
// and the singleflight plus the shared DS/zone-key caches merge the two
// walks, so — on the same upstream, or once the prefetch's fetch has landed
// in the shared DS/zone-key caches — no query is issued twice and none is
// issued that the winning walk would not issue itself (the singleflight is
// scope-keyed: a winner on a different upstream overlaps the prefetch's
// in-flight fetch for at most one duplicate query per name before the cache
// lands).  Best-effort: a failure leaves the caches cold and the winning
// walk starts from scratch.
func (c *CryptoValidator) WarmChain(ctx context.Context, scope, qname string, lookup LookupFunc) error {
	if c == nil || !c.HasTrustAnchors() {
		return nil
	}
	name := dnsutil.Canonical(qname)
	if name == "." || name == "" {
		return nil
	}
	total := countLabels(name)
	if total < 1 {
		return nil
	}
	// The parent zone: qname minus its leftmost label.  For a bare TLD
	// ("com.") the parent is the root — WarmRootKeys owns that fetch.
	parent := lastNLabels(name, total-1)
	if parent == "." {
		return nil
	}
	vctx, cancel := context.WithTimeout(ctx, config.DefaultDNSSECValidationTimeout)
	defer cancel()
	val := &chainValidation{
		cv:      c,
		ctx:     vctx,
		scope:   scope,
		lookup:  lookup,
		budget:  newWorkBudget(),
		noDS:    make(map[string]bool),
		dsAlg18: make(map[string]bool),
	}
	_, _, err := val.findZone(parent, true)
	return err
}

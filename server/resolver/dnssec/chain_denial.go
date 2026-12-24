package dnssec

import (
	"fmt"
	"slices"
	"strings"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type chainDenialRecords struct {
	nsecs  []*dns.NSEC
	nsec3s []*dns.NSEC3
}

// nsSigners validates every RRset in the authority section and maps each
// authenticated RRset key to its canonical signer zone name. Wildcard
// expansions are rejected (NSEC/NSEC3 records are never wildcard-expanded).
func (v *chainValidation) nsSigners() map[rrsetKey]string {
	if v.signers == nil {
		v.signers = make(map[rrsetKey]string)
		for key, rrset := range v.nsRRsets {
			if v.budget.cryptoOps <= 0 {
				break
			}
			sig, err := v.verifyRRset(rrset, v.nsSigs[key])
			if err == nil && !isWildcardExpansion(sig) {
				v.signers[key] = dnsutil.Canonical(sig.SignerName)
			}
		}
	}
	return v.signers
}

// authenticatedNs returns only the records (and covering RRSIGs) from the
// response's authority section whose RRsets passed cryptographic validation.
func (v *chainValidation) authenticatedNs() []dns.RR {
	signers := v.nsSigners()
	var out []dns.RR
	for _, rr := range v.ns {
		if rr == nil {
			continue
		}
		if _, ok := signers[keyOfRR(rr)]; ok {
			out = append(out, rr)
		}
	}
	return out
}

// verifiedDenialRRs returns all authenticated NSEC/NSEC3 records from the
// authority section for RFC 8198 aggressive negative caching.
func (v *chainValidation) verifiedDenialRRs() []dns.RR {
	signers := v.nsSigners()
	var proof []dns.RR
	for key := range signers {
		if key.rrtype != dns.TypeNSEC && key.rrtype != dns.TypeNSEC3 {
			continue
		}
		proof = append(proof, v.nsRRsets[key]...)
	}
	return proof
}

// denialRecords collects authenticated NSEC/NSEC3 records grouped by signer
// zone (at or above qname) and filtered by RFC 6840 §4.1 bitmap rules.
func (v *chainValidation) denialRecords(qname string, qtype uint16) map[string]chainDenialRecords {
	zones := make(map[string]chainDenialRecords)
	for key, zone := range v.nsSigners() {
		if !isSubDomain(zone, qname) {
			continue
		}
		recs := zones[zone]
		for _, rr := range v.nsRRsets[key] {
			switch r := rr.(type) {
			case *dns.NSEC:
				owner := dnsutil.Canonical(r.Header().Name)
				if !isSubDomain(owner, qname) || bitmapCanDeny(r.TypeBitMap, owner, qname, qtype) {
					recs.nsecs = append(recs.nsecs, r)
				}
			case *dns.NSEC3:
				if v.chainNSEC3Usable(r, zone) && v.nsec3CanDeny(r, qname, qtype) {
					recs.nsec3s = append(recs.nsec3s, r)
				}
			}
		}
		zones[zone] = recs
	}
	return zones
}

// validateWildcard verifies RFC 4035 §5.3.4 / RFC 5155 §8.8: the authority
// section must prove no closer match exists for sig's owner than the wildcard
// at sig.Labels.
func (v *chainValidation) validateWildcard(sig *dns.RRSIG) (optOut bool, err error) {
	owner := dnsutil.Canonical(sig.Header().Name)
	signer := dnsutil.Canonical(sig.SignerName)
	ce := lastNLabels(owner, int(sig.Labels))
	nextCloser := lastNLabels(owner, int(sig.Labels)+1)

	recs := v.denialRecords(owner, sig.TypeCovered)[signer]
	for _, n := range recs.nsecs {
		if !nsecDeniesNothingBelow(n, owner) &&
			isDomainInRange(owner, n.Header().Name, n.NextDomain) &&
			nsecClosestEncloser(owner, n) == ce {
			return false, nil
		}
	}
	if cover := v.nsec3Covering(recs.nsec3s, nextCloser); cover != nil {
		return cover.Flags&nsec3OptOutFlag != 0, nil
	}
	if v.budget.cryptoOps <= 0 {
		return false, ErrLimitExceeded
	}
	return false, fmt.Errorf("%w: wildcard expansion to %s", ErrWildcardUnproven, owner)
}

// validateDenial authenticates an NXDOMAIN or NODATA denial for qname/qtype.
// Returns (optOut, proofRRs, err): err==nil when proven, ErrInsecureDelegation
// when the name falls under a provably unsigned delegation, or bogus otherwise.
func (v *chainValidation) validateDenial(qname string, qtype, rcode uint16) (optOut bool, proof []dns.RR, err error) {
	var optOutProof []dns.RR
	for _, recs := range v.denialRecords(qname, qtype) {
		if chainNSECProvesDenial(recs.nsecs, qname, qtype, rcode) {
			return false, asProofRRs(recs.nsecs), nil
		}
		if proven, isOptOut := v.chainNSEC3ProvesDenial(recs.nsec3s, qname, qtype, rcode); proven {
			if !isOptOut {
				return false, asProofRRs(recs.nsec3s), nil
			}
			optOutProof = asProofRRs(recs.nsec3s)
		}
	}
	if len(optOutProof) > 0 {
		// RFC 5155 §9.2: Opt-Out proofs are cryptographically valid but MUST
		// NOT assert AD (the covered span may contain unsigned delegations).
		return true, optOutProof, nil
	}
	if v.budget.cryptoOps <= 0 {
		return false, nil, ErrLimitExceeded
	}
	if v.budget.nsec3Unsupported {
		// RFC 9276 §3.2: the authoritative's NSEC3 parameters exceed the
		// validator's cap — report the unsupported parameters (EDE 27), not
		// a generic missing-NSEC.  The fail-closed verdict itself stands.
		return false, nil, ErrUnsupportedNSEC3Iterations
	}
	// No authenticated proof of denial: check whether qname sits beneath a
	// provably unsigned delegation.
	if _, _, err := v.findZone(qname, false); err != nil {
		return false, nil, err
	}
	return false, nil, fmt.Errorf("%w: %s/%s", ErrMissingNSEC, qname, dns.TypeToString[qtype])
}

// verifyDSDenial verifies parent-signed NSEC/NSEC3 records proving that no DS
// exists at name (RFC 4035 §5.2, RFC 5155 §8.6). Returns (insecure, ttl, err):
// insecure=true for a delegation without DS (or Opt-Out cover), insecure=false
// for a non-delegation name in the parent zone, and an error if unproven.
func (v *chainValidation) verifyDSDenial(ns []dns.RR, name string, parentKeys []*dns.DNSKEY) (insecure bool, ttl uint32, err error) {
	zone := dnsutil.Canonical(parentKeys[0].Header().Name)
	rrsets, sigs := groupSection(ns)

	for key, rrset := range rrsets {
		if key.rrtype != dns.TypeNSEC && key.rrtype != dns.TypeNSEC3 {
			continue
		}
		if !v.verifyAnyRRSIG(sigs[key], parentKeys, rrset) {
			if v.budget.cryptoOps <= 0 {
				return false, 0, ErrLimitExceeded
			}
			continue
		}
		recTTL := min(minRRTTL(rrset), SigValidityCap(sigs[key]))
		for _, rr := range rrset {
			switch r := rr.(type) {
			case *dns.NSEC:
				owner := dnsutil.Canonical(r.Header().Name)
				if owner == name {
					if bitmapProvesInsecureDelegation(r.TypeBitMap) {
						return true, recTTL, nil
					}
					if bitmapProvesNoDelegation(r.TypeBitMap) {
						return false, recTTL, nil
					}
				} else if nsecProvesENT(r, name) {
					return false, recTTL, nil
				}
			case *dns.NSEC3:
				if !v.chainNSEC3Usable(r, zone) {
					continue
				}
				if v.nsec3Matches(r, name) {
					if bitmapProvesInsecureDelegation(r.TypeBitMap) {
						return true, recTTL, nil
					}
					if bitmapProvesNoDelegation(r.TypeBitMap) {
						return false, recTTL, nil
					}
				} else if r.Flags&nsec3OptOutFlag != 0 && v.nsec3Covers(r, name) {
					return true, recTTL, nil
				}
			}
		}
	}
	if v.budget.cryptoOps <= 0 {
		return false, 0, ErrLimitExceeded
	}
	if v.budget.nsec3Unsupported {
		// RFC 9276 §3.2 — same verdict attribution as validateDenial.
		return false, 0, ErrUnsupportedNSEC3Iterations
	}
	return false, 0, fmt.Errorf("%w: unauthenticated denial of DS for %s", ErrMissingNSEC, name)
}

func chainNSECProvesDenial(nsecs []*dns.NSEC, qname string, qtype, rcode uint16) bool {
	if len(nsecs) == 0 {
		return false
	}
	switch rcode {
	case dns.RcodeNameError:
		return nsecProvesNXDOMAIN(nsecs, qname)
	case dns.RcodeSuccess:
		return nsecProvesNODATA(nsecs, qname, qtype)
	}
	return false
}

func (v *chainValidation) chainNSEC3ProvesDenial(nsec3s []*dns.NSEC3, qname string, qtype, rcode uint16) (proven, optOut bool) {
	if len(nsec3s) == 0 || !nsec3ParamsConsistent(nsec3s) {
		return false, false
	}
	switch rcode {
	case dns.RcodeNameError:
		// RFC 9824 §5.1: a compact answer's restored NXDOMAIN proof is a
		// single NSEC3 matching H(qname) with the NXNAME pseudo-type set —
		// accepted here exactly as nsecProvesNXDOMAIN accepts its NSEC
		// counterpart (matchesNSEC3NXDOMAIN on the walk side does too).
		// A matching record asserts qname's nonexistence outright, so the
		// opt-out flag on it carries no span semantics (optOut stays false).
		if r := v.nsec3Matching(nsec3s, qname); r != nil && slices.Contains(r.TypeBitMap, dns.TypeNXNAME) {
			return true, false
		}
		ce, cover := v.nsec3ClosestEncloser(nsec3s, qname)
		if cover == nil {
			return false, false
		}
		if cover.Flags&nsec3OptOutFlag != 0 {
			return true, true
		}
		return v.nsec3Covering(nsec3s, wildcardAtEncloser(ce)) != nil, false
	case dns.RcodeSuccess:
		if r := v.nsec3Matching(nsec3s, qname); r != nil {
			return !bitmapHasType(r.TypeBitMap, qtype), false
		}
		ce, cover := v.nsec3ClosestEncloser(nsec3s, qname)
		if cover == nil {
			return false, false
		}
		if qtype == dns.TypeDS && cover.Flags&nsec3OptOutFlag != 0 {
			return true, true
		}
		if r := v.nsec3Matching(nsec3s, wildcardAtEncloser(ce)); r != nil {
			return !bitmapHasType(r.TypeBitMap, qtype), cover.Flags&nsec3OptOutFlag != 0
		}
	}
	return false, false
}

func (v *chainValidation) nsec3CanDeny(r *dns.NSEC3, qname string, qtype uint16) bool {
	for n := countLabels(qname); n >= 0; n-- {
		if owner := lastNLabels(qname, n); v.nsec3Matches(r, owner) {
			return bitmapCanDeny(r.TypeBitMap, owner, qname, qtype)
		}
	}
	return true
}

func (v *chainValidation) nsec3ClosestEncloser(nsec3s []*dns.NSEC3, qname string) (ce string, cover *dns.NSEC3) {
	for n := countLabels(qname) - 1; n >= 0; n-- {
		cand := lastNLabels(qname, n)
		if matched := v.nsec3Matching(nsec3s, cand); matched != nil {
			if slices.Contains(matched.TypeBitMap, dns.TypeDNAME) {
				return "", nil
			}
			return cand, v.nsec3Covering(nsec3s, lastNLabels(qname, n+1))
		}
	}
	return "", nil
}

func (v *chainValidation) nsec3Matching(nsec3s []*dns.NSEC3, name string) *dns.NSEC3 {
	for _, r := range nsec3s {
		if v.nsec3Matches(r, name) {
			return r
		}
	}
	return nil
}

func (v *chainValidation) nsec3Covering(nsec3s []*dns.NSEC3, name string) *dns.NSEC3 {
	for _, r := range nsec3s {
		if v.nsec3Covers(r, name) {
			return r
		}
	}
	return nil
}

func (v *chainValidation) nsec3Matches(r *dns.NSEC3, name string) bool {
	owner, zone := splitNSEC3Owner(r)
	if !isSubDomain(zone, name) {
		return false
	}
	h := nsec3HashNameWithBudget(name, r.Hash, r.Iterations, r.Salt, v.budget)
	return h != "" && h == owner
}

func (v *chainValidation) nsec3Covers(r *dns.NSEC3, name string) bool {
	owner, zone := splitNSEC3Owner(r)
	if !isSubDomain(zone, name) {
		return false
	}
	h := nsec3HashNameWithBudget(name, r.Hash, r.Iterations, r.Salt, v.budget)
	if h == "" {
		return false
	}
	next := strings.ToLower(r.NextDomain)
	return isDomainInRange(h, owner, next)
}

func splitNSEC3Owner(r *dns.NSEC3) (hash, zone string) {
	h, z, _ := strings.Cut(dnsutil.Canonical(r.Header().Name), ".")
	return strings.ToLower(h), dnsutil.Fqdn(z)
}

// chainNSEC3Usable reports whether r can participate in a chain denial
// proof.  Records whose parameters exceed the validator's support (RFC 9276
// §3.2) mark the budget's nsec3Unsupported flag — the denial failure then
// reports EDE 27, not a generic missing-NSEC, matching the walk path's
// verdict attribution.
func (v *chainValidation) chainNSEC3Usable(r *dns.NSEC3, zone string) bool {
	if r.Hash != dns.SHA1 || r.Iterations > config.DefaultMaxNSEC3Iterations {
		if v.budget != nil {
			v.budget.nsec3Unsupported = true
		}
		return false
	}
	_, ownerZone := splitNSEC3Owner(r)
	return ownerZone == zone && r.Flags <= 1
}

func bitmapProvesInsecureDelegation(bitmap []uint16) bool {
	return slices.Contains(bitmap, dns.TypeNS) &&
		!slices.Contains(bitmap, dns.TypeDS) &&
		!slices.Contains(bitmap, dns.TypeSOA)
}

func bitmapProvesNoDelegation(bitmap []uint16) bool {
	return !slices.Contains(bitmap, dns.TypeNS) && !slices.Contains(bitmap, dns.TypeDS)
}

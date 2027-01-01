// NSEC3 denial-of-existence proofs: hash-chain matching (closest encloser,
// NXDOMAIN/NODATA), opt-out handling, and name hashing.

package dnssec

import (
	"fmt"
	"slices"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// verifyNSEC3 verifies the NSEC3 denial-of-existence proof (RFC 5155 §7–8).
// All NSEC3 records are first filtered to the RRSIG-verified subset (skipping
// ancestor delegations per RFC 6840 §4.1).  The verified subset must share
// consistent NSEC3 parameters (§7.2).  If the proof passes, the denial is
// cryptographically valid.  The verified subset is returned so callers can
// base the RFC 5155 §9.2 Opt-Out AD-suppression decision on exactly the
// records relied upon, not on unrelated NSEC3s in the response — and so RFC
// 8198 aggressive negative caching indexes only individually verified records.
func (c *CryptoValidator) verifyNSEC3(authSigs []*dns.RRSIG, nsec3s []*dns.NSEC3, verifiedDNSKEYs []*dns.DNSKEY, normalizedQname string, qtype uint16, denialType string, budget *workBudget) ([]*dns.NSEC3, bool, bool) {
	verified := c.filterVerifiedNSEC3(authSigs, nsec3s, verifiedDNSKEYs, qtype, budget)
	if len(verified) == 0 {
		return verified, false, false
	}
	if !nsec3ParamsConsistent(verified) {
		return verified, false, false
	}
	params := verified[0]
	valid, adSuppressed := matchesNSEC3DenialWithBudget(verified, normalizedQname, qtype, denialType, params.Hash, params.Iterations, params.Salt, budget)
	return verified, valid, adSuppressed
}

// filterVerifiedNSEC3 returns the subset of NSEC3 records whose RRSIGs verify
// against the trusted DNSKEYs, skipping ancestor delegation records.
//
// The ancestor-delegation exclusion (RFC 6840 §4.1: NS=1, SOA=0 must not
// prove non-existence BELOW the zone cut) does NOT apply to DS queries: the
// delegation's own NSEC3 is exactly the record that proves whether the DS
// RRset exists AT the zone cut. Skipping it broke no-DS NODATA proofs for
// Opt-Out zones like .com/.net.
func (c *CryptoValidator) filterVerifiedNSEC3(authSigs []*dns.RRSIG, nsec3s []*dns.NSEC3, verifiedDNSKEYs []*dns.DNSKEY, qtype uint16, budget *workBudget) []*dns.NSEC3 {
	var verified []*dns.NSEC3
	for _, nsec3 := range nsec3s {
		if budget != nil && budget.cryptoOps <= 0 {
			return verified
		}
		// RFC 5155 §8.2: NSEC3 RRs with flags other than 0 and the Opt-Out
		// bit (0x01) MUST be ignored.
		if nsec3.Flags&^nsec3OptOutFlag != 0 {
			continue
		}
		if qtype != dns.TypeDS && isAncestorDelegationNSEC3(nsec3) {
			continue
		}
		rrsigs := FindRRSIGs(authSigs, nsec3.Header().Name, dns.TypeNSEC3)
		if c.verifyNSEC3RRSIG(nsec3, rrsigs, verifiedDNSKEYs, budget) {
			verified = append(verified, nsec3)
		}
	}
	return verified
}

// verifyNSEC3RRSIG verifies the RRSIG covering a single NSEC3 record against
// the trusted DNSKEYs.
func (c *CryptoValidator) verifyNSEC3RRSIG(nsec3 *dns.NSEC3, rrsigs []*dns.RRSIG, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) bool {
	if len(rrsigs) == 0 {
		return false
	}
	rrset := []dns.RR{nsec3}
	keyTags := KeyTags(verifiedDNSKEYs)
	for _, sig := range rrsigs {
		if sig == nil || isWildcardExpansion(sig) {
			continue
		}
		for i, key := range verifiedDNSKEYs {
			if !isUsableZoneKey(key) || keyTags[i] != sig.KeyTag || key.Algorithm != sig.Algorithm {
				continue
			}
			if err := budget.spendCrypto(); err != nil {
				return false
			}
			if err := c.VerifyRRset(rrset, sig, key); err != nil {
				continue
			}
			return true
		}
	}
	return false
}

// matchesNSEC3Denial checks whether the verified NSEC3 set proves the
// requested denial (RFC 5155 §8.4 NXDOMAIN, §8.5 NODATA, §8.7 wildcard NODATA).

func matchesNSEC3DenialWithBudget(verified []*dns.NSEC3, normalizedQname string, qtype uint16, denialType string, hashAlg uint8, iterations uint16, salt string, budget *workBudget) (proven, adSuppressed bool) {
	switch denialType {
	case "NXDOMAIN":
		return matchesNSEC3NXDOMAIN(verified, normalizedQname, hashAlg, iterations, salt, budget)
	case "NODATA":
		return matchesNSEC3NODATA(verified, normalizedQname, qtype, hashAlg, iterations, salt, budget)
	}
	return false, false
}

// matchesNSEC3NXDOMAIN implements RFC 5155 §8.4.
//  1. Closest-encloser proof (§8.3): findClosestEncloser validates both the CE
//     match and the next-closer cover in a single traversal.
//  2. Wildcard denial: an NSEC3 must cover H(*.closest_encloser) — a matching
//     record would mean the wildcard exists, which contradicts NXDOMAIN.
func matchesNSEC3NXDOMAIN(verified []*dns.NSEC3, qname string, hashAlg uint8, iterations uint16, salt string, budget *workBudget) (proven, adSuppressed bool) {
	// RFC 9824 §5.1: a compact answer's restored NXDOMAIN proof is a single
	// NSEC3 matching H(qname) whose bitmap carries the NXNAME pseudo-type —
	// an exact match never satisfies the closest-encloser proof below.
	if h := nsec3HashNameWithBudget(qname, hashAlg, iterations, salt, budget); h != "" {
		if matched := matchNSEC3(verified, h); matched != nil && slices.Contains(matched.TypeBitMap, dns.TypeNXNAME) {
			return true, false
		}
	}
	ce, ok := findClosestEncloserWithBudget(verified, qname, hashAlg, iterations, salt, budget)
	if !ok {
		return false, false
	}
	wildcardHash := nsec3HashNameWithBudget(wildcardAtEncloser(ce), hashAlg, iterations, salt, budget)
	if wildcardHash == "" {
		return false, false
	}
	if !hasNSEC3Covering(verified, wildcardHash) {
		return false, false
	}
	// RFC 5155 §9.2: AD is suppressed only when the NSEC3 RR covering the
	// next-closer name of this closest-encloser proof has the Opt-Out flag —
	// an unrelated Opt-Out NSEC3 in the verified set must not suppress it.
	return true, nextCloserCoverOptsOut(verified, qname, ce, hashAlg, iterations, salt, budget)
}

// matchesNSEC3NODATA implements RFC 5155 §8.5 and §8.7.
func matchesNSEC3NODATA(verified []*dns.NSEC3, qname string, qtype uint16, hashAlg uint8, iterations uint16, salt string, budget *workBudget) (proven, adSuppressed bool) {
	qnameHash := nsec3HashNameWithBudget(qname, hashAlg, iterations, salt, budget)
	if qnameHash == "" {
		return false, false
	}

	// §8.5: exact match on H(qname) — no closest-encloser proof, so §9.2
	// opt-out suppression never applies.
	if matched := matchNSEC3(verified, qnameHash); matched != nil {
		return !bitmapHasType(matched.TypeBitMap, qtype), false
	}

	// §8.7: no QNAME match — try wildcard NODATA
	ce, ok := findClosestEncloserWithBudget(verified, qname, hashAlg, iterations, salt, budget)
	if !ok {
		return false, false
	}
	wildcardHash := nsec3HashNameWithBudget(wildcardAtEncloser(ce), hashAlg, iterations, salt, budget)
	if wildcardHash == "" {
		return false, false
	}
	optOut := nextCloserCoverOptsOut(verified, qname, ce, hashAlg, iterations, salt, budget)
	matched := matchNSEC3(verified, wildcardHash)
	if matched == nil {
		// RFC 5155 §8.6: for DS the Opt-Out cover of the NEXT CLOSER name
		// (the child of the closest encloser toward the qname, §8.3) proves
		// the insecure delegation — the cover of H(qname) and the cover of
		// the next closer diverge when the closest encloser is a higher
		// ancestor.  §8.7 requires an NSEC3 RR that MATCHES the wildcard for
		// every other type (the Opt-Out span may hold the wildcard itself).
		if qtype == dns.TypeDS {
			ncHash := nsec3HashNameWithBudget(nsec3NextCloser(qname, ce), hashAlg, iterations, salt, budget)
			if ncHash == "" {
				return false, false
			}
			return nsec3CoveringHasOptOut(verified, ncHash), true
		}
		return false, false
	}
	// §8.7 wildcard NODATA still rests on a closest-encloser proof: AD
	// follows the Opt-Out flag of the next-closer cover (RFC 5155 §9.2).
	return !bitmapHasType(matched.TypeBitMap, qtype), optOut
}

// nextCloserCoverOptsOut reports whether the NSEC3 covering the next-closer
// name (the immediate child of the closest encloser toward qname, RFC 5155
// §8.3) carries the Opt-Out flag — the single record §9.2 keys AD
// suppression on inside a closest-encloser proof.
func nextCloserCoverOptsOut(verified []*dns.NSEC3, qname, ce string, hashAlg uint8, iterations uint16, salt string, budget *workBudget) bool {
	ncHash := nsec3HashNameWithBudget(nsec3NextCloser(qname, ce), hashAlg, iterations, salt, budget)
	if ncHash == "" {
		return false
	}
	return nsec3CoveringHasOptOut(verified, ncHash)
}

// ── NSEC3 proof helpers ─────────────────────────────────────────────────────

// findClosestEncloser implements RFC 5155 §8.3.

func findClosestEncloserWithBudget(verified []*dns.NSEC3, qname string, hashAlg uint8, iterations uint16, salt string, budget *workBudget) (string, bool) {
	sname := qname
	covered := false

	for {
		h := nsec3HashNameWithBudget(sname, hashAlg, iterations, salt, budget)
		if h == "" {
			return "", false
		}

		if matched := matchNSEC3(verified, h); matched != nil {
			if covered {
				if slices.Contains(matched.TypeBitMap, dns.TypeDNAME) {
					return "", false
				}
				return sname, true
			}
			return "", false
		}

		covered = hasNSEC3Covering(verified, h)

		next := stripLeftmostLabel(sname)
		if next == "" || next == sname {
			return "", false
		}
		sname = next
	}
}

// nsec3HashLabel returns the leftmost (hash) label of an NSEC3 owner name,
// lowercased for comparison.  Also works on bare NextDomain hashes — if there
// is no dot, the whole string is returned lowercased.
func nsec3HashLabel(owner string) string {
	return zdnsutil.NSEC3HashLabel(owner)
}

// nsec3ParamsConsistent checks that all NSEC3 records share the same hash
// algorithm, iterations, and salt (RFC 5155 §7.2, §8.2).
func nsec3ParamsConsistent(nsec3s []*dns.NSEC3) bool {
	if len(nsec3s) < 2 {
		return true
	}
	first := nsec3s[0]
	for _, n := range nsec3s[1:] {
		if n.Hash != first.Hash || n.Iterations != first.Iterations || n.Salt != first.Salt {
			return false
		}
	}
	return true
}

// stripLeftmostLabel strips the leftmost label from an absolute DNS name.
// E.g., "a.b.example.com." → "b.example.com.".
// Returns "" if there are no more labels to strip.
func stripLeftmostLabel(name string) string {
	idx := strings.IndexByte(name, '.')
	if idx < 0 || idx == len(name)-1 {
		return ""
	}
	return name[idx+1:]
}

// nsec3NextCloser returns the next-closer name for a qname whose closest
// encloser is ce (RFC 5155 §8.3): the name one label longer than the closest
// encloser on the path toward the qname — the immediate child of ce.  When
// ce is the qname's parent the next closer IS the qname.  ce is always an
// ancestor of qname (it comes from the §8.3 walk), so the loop terminates;
// a non-ancestor falls back to the qname.
func nsec3NextCloser(qname, ce string) string {
	nc := qname
	for nc != ce {
		parent := stripLeftmostLabel(nc)
		if parent == "" || parent == nc {
			return qname
		}
		if parent == ce {
			return nc
		}
		nc = parent
	}
	return qname
}

// nsec3HashName hashes a domain name using the NSEC3 parameters specified in the
// record (algorithm, iterations, salt) per RFC 5155 §5. Delegates to the
// library's dnsutil.NSEC3Name which implements the correct H(name || salt)
// ordering. Iterations are capped at config.DefaultMaxNSEC3Iterations to
// prevent DoS attacks.
func nsec3HashName(name string, hashAlg uint8, iterations uint16, salt string) string {
	return nsec3HashNameWithBudget(name, hashAlg, iterations, salt, nil)
}

func nsec3HashNameWithBudget(name string, hashAlg uint8, iterations uint16, salt string, budget *workBudget) string {
	if !isSupportedNSEC3Hash(hashAlg) {
		return ""
	}
	if iterations > config.DefaultMaxNSEC3Iterations {
		// Do not silently change the hash input: hashing with a different
		// iteration count can never match the zone's NSEC3 owner names.
		// Fail closed on unsupported parameters instead — the budget marks
		// the unsupported parameters so the proof error surfaces EDE 27
		// (RFC 9276 §3.2) instead of a generic NSEC-missing.
		if budget != nil {
			budget.nsec3Unsupported = true
		}
		return ""
	}
	canon := dnsutil.Canonical(name)
	if budget != nil {
		// Materialize the cache lazily (newWorkBudget leaves it nil — most
		// responses carry no NSEC3) so the hash lands in the cryptoOps
		// budget AND the per-validation memo both stay live.  A nil table
		// here would silently drop the CVE-2023-50387 spend accounting and
		// re-hash every owner/wildcard/next-closer name.  The budget is
		// per-validation (never shared across goroutines), so no lock.
		if budget.hashes == nil {
			budget.hashes = make(map[nsec3HashKey]string)
		}
		key := nsec3HashKey{name: canon, salt: salt, iterations: iterations}
		if cached, ok := budget.hashes[key]; ok {
			return cached
		}
		if err := budget.spendCrypto(); err != nil {
			return ""
		}
		h := strings.ToLower(dnsutil.NSEC3Name(canon, salt, iterations))
		budget.hashes[key] = h
		return h
	}
	return strings.ToLower(dnsutil.NSEC3Name(canon, salt, iterations))
}

// ── Denial-of-existence dispatch ─────────────────────────────────────────────

// isAncestorDelegationNSEC3 checks whether an NSEC3 record acts as a
// delegation cover per RFC 6840 §4.1.  An NSEC3 with NS=1, SOA=0 acts
// as an ancestor delegation — it MUST NOT prove non-existence below
// the zone cut.
func isAncestorDelegationNSEC3(nsec3 *dns.NSEC3) bool {
	hasNS := slices.Contains(nsec3.TypeBitMap, dns.TypeNS)
	hasSOA := slices.Contains(nsec3.TypeBitMap, dns.TypeSOA)
	return hasNS && !hasSOA
}

// ── NSEC3 denial-of-existence ────────────────────────────────────────────────

// matchNSEC3 returns the first NSEC3 whose owner hash label equals hash,
// or nil if none matches.
func matchNSEC3(verified []*dns.NSEC3, hash string) *dns.NSEC3 {
	h := strings.ToLower(hash)
	for _, n := range verified {
		if nsec3HashLabel(n.Header().Name) == h {
			return n
		}
	}
	return nil
}

// hasNSEC3Covering reports whether any NSEC3 in the verified set covers hash
// (i.e., hash falls inside the (owner, next) interval of that record).
func hasNSEC3Covering(verified []*dns.NSEC3, hash string) bool {
	for _, n := range verified {
		owner := nsec3HashLabel(n.Header().Name)
		next := strings.ToLower(n.NextDomain)
		if isDomainInRange(hash, owner, next) {
			return true
		}
	}
	return false
}

// nsec3CoveringHasOptOut reports whether the NSEC3 covering hash carries the
// Opt-Out flag (RFC 5155 §6.1 bit 0x01).  Used by covered-name NODATA
// validation — only Opt-Out space may lack an exact-match NSEC3 for a name
// that exists (RFC 5155 §8.6).
func nsec3CoveringHasOptOut(verified []*dns.NSEC3, hash string) bool {
	for _, n := range verified {
		owner := nsec3HashLabel(n.Header().Name)
		next := strings.ToLower(n.NextDomain)
		if isDomainInRange(hash, owner, next) {
			return n.Flags&nsec3OptOutFlag != 0
		}
	}
	return false
}

// isDenialOfExistenceValid verifies signed NSEC/NSEC3 records against the
// trusted DNSKEYs and checks that they cryptographically prove the non-existence
// of the queried name (NXDOMAIN) or type (NODATA). This prevents an attacker
// from satisfying validation with a validly-signed NSEC from the same zone
// that covers a different name. (RFC 4035 section 5.4, RFC 6840 section 4.1)
//
// proof carries the RRSIG-verified NSEC/NSEC3 records the denial rests on —
// RFC 8198 aggressive negative caching indexes only these, never the raw
// authority section (which may hold unverified extras).
func (c *CryptoValidator) isDenialOfExistenceValid(response *dns.Msg, qname string, qtype uint16, verifiedDNSKEYs []*dns.DNSKEY, denialType string, budget *workBudget) (validated, adSuppressed bool, proof []dns.RR, err error) {
	authSigs := CollectRRSIGs(response.Ns, response.Extra)
	normalizedQname := strings.ToLower(qname)

	verifiedNSEC, valid := c.verifyNSEC(authSigs, findNSEC(response.Ns), verifiedDNSKEYs, normalizedQname, qtype, denialType, budget)
	if valid {
		return true, false, asProofRRs(verifiedNSEC), nil
	}
	if budget != nil && budget.cryptoOps <= 0 {
		return false, false, nil, ErrLimitExceeded
	}

	nsec3s := findNSEC3(response.Ns)
	verifiedNSEC3, valid, adSuppressed := c.verifyNSEC3(authSigs, nsec3s, verifiedDNSKEYs, normalizedQname, qtype, denialType, budget)
	if valid {
		// RFC 5155 §9.2: an Opt-Out proof is cryptographically valid — the
		// validator SHOULD NOT set the AD bit for such a response.  The
		// decision keys on the NSEC3 covering the next-closer name of the
		// closest-encloser proof, not on unrelated Opt-Out NSEC3s in the
		// response, and never applies to a proof without a closest-encloser
		// component (an exact-match NODATA).
		if adSuppressed && log.IsDebug() {
			log.Debugf("SECURITY: NSEC3 Opt-Out proof for %s of %s — AD suppressed (RFC 5155 §9.2)", denialType, qname)
		}
		return true, adSuppressed, asProofRRs(verifiedNSEC3), nil
	}
	if budget != nil && budget.cryptoOps <= 0 {
		return false, false, nil, ErrLimitExceeded
	}
	if budget != nil && budget.nsec3Unsupported {
		// RFC 9276 §3.2: the authoritative's NSEC3 parameters exceed the
		// validator's cap — report the unsupported parameters (EDE 27), not
		// a generic missing-NSEC.  The fail-closed verdict itself stands.
		return false, false, nil, ErrUnsupportedNSEC3Iterations
	}
	if len(nsec3s) > 0 {
		return false, false, nil, fmt.Errorf("%w: NSEC3 records present but do not prove %s of %s (type=%s)", ErrMissingNSEC, denialType, qname, dns.TypeToString[qtype])
	}

	return false, false, nil, fmt.Errorf("%w: no signed NSEC/NSEC3 for %s", ErrMissingNSEC, denialType)
}

// harvestVerifiedDenials returns the signature-verified NSEC and NSEC3 records
// from a response's authority section (used for wildcard expansion proofs and
// RFC 8198 §5.3 aggressive negative caching).
func (c *CryptoValidator) harvestVerifiedDenials(response *dns.Msg, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) ([]*dns.NSEC, []*dns.NSEC3) {
	authSigs := CollectRRSIGs(response.Ns, response.Extra)
	verifiedNSEC, _ := c.verifyNSEC(authSigs, findNSEC(response.Ns), verifiedDNSKEYs, "", 0, "", budget)       // _ = bool: harvest collects verified records only
	verifiedNSEC3, _, _ := c.verifyNSEC3(authSigs, findNSEC3(response.Ns), verifiedDNSKEYs, "", 0, "", budget) // _ = bool: harvest collects verified records only
	return verifiedNSEC, verifiedNSEC3
}

func mergeProofRRs(nsecs []*dns.NSEC, nsec3s []*dns.NSEC3) []dns.RR {
	nsecProof := asProofRRs(nsecs)
	nsec3Proof := asProofRRs(nsec3s)
	if len(nsecProof) == 0 {
		return nsec3Proof
	}
	return append(nsecProof, nsec3Proof...)
}

// asProofRRs widens a typed verified NSEC/NSEC3 slice to the record-slice
// form carried on QueryResult.DenialProof.
func asProofRRs[T dns.RR](verified []T) []dns.RR {
	if len(verified) == 0 {
		return nil
	}
	proof := make([]dns.RR, len(verified))
	for i, rr := range verified {
		proof[i] = rr
	}
	return proof
}

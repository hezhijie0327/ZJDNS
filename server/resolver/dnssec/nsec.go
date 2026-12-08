package dnssec

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

const nsec3OptOutFlag = 0x01

// ── NSEC denial-of-existence ─────────────────────────────────────────────────

// verifyNSEC checks whether any NSEC record in the slice cryptographically
// proves the non-existence of the queried name or type.  The RRSIG-verified
// subset is returned alongside the verdict — RFC 8198 aggressive negative
// caching may only index individually verified NSEC records.
func (c *CryptoValidator) verifyNSEC(authSigs []*dns.RRSIG, nsecs []*dns.NSEC, verifiedDNSKEYs []*dns.DNSKEY, normalizedQname string, qtype uint16, denialType string, budget *workBudget) ([]*dns.NSEC, bool) {
	// Verify signatures once and collect the whole verified set — the
	// NXDOMAIN verdict is set-level: RFC 4035 §5.4's wildcard proof may be
	// carried by a different NSEC than the one covering the qname.
	verified := make([]*dns.NSEC, 0, len(nsecs))
	for _, nsec := range nsecs {
		if budget != nil && budget.cryptoOps <= 0 {
			return verified, false
		}
		rrsigs := FindRRSIGs(authSigs, nsec.Header().Name, dns.TypeNSEC)
		// Verify BEFORE the delegation filter: the RFC 6840 §4.1 SignerName
		// scan must judge on cryptographically verified signatures only.
		// authSigs also holds unverifiable replayed material (e.g. the
		// child-zone apex NSEC RRSIG an on-path attacker rides alongside the
		// real parent-zone delegation NSEC) — an unverified decoy whose
		// SignerName equals the NSEC owner would otherwise short-circuit the
		// filter and let the delegation NSEC prove non-existence below its
		// zone cut.
		passedSigs := c.verifyNSECsig(nsec, rrsigs, verifiedDNSKEYs, budget)
		if len(passedSigs) == 0 {
			continue
		}
		// RFC 6840 §4.1: ancestor delegation NSEC MUST NOT prove non-existence
		// below that zone cut.  However, an NSEC whose owner matches the
		// queried name proves NODATA AT the delegation point itself (e.g. no
		// DS for an insecure delegation — RFC 4035 §5.2), which is valid.
		if isAncestorDelegation(nsec, passedSigs) && !dns.EqualName(nsec.Header().Name, normalizedQname) {
			continue
		}
		verified = append(verified, nsec)
	}
	if denialType == "NXDOMAIN" {
		return verified, nsecProvesNXDOMAIN(verified, normalizedQname)
	}
	return verified, nsecProvesNODATA(verified, normalizedQname, qtype)
}

// nsecProvesNODATA implements the RFC 4035 §5.4 NODATA checks over the whole
// verified NSEC set: an NSEC matching the qname whose bitmap lacks QTYPE (§5.4
// first bullet), an empty non-terminal proven by a covering NSEC whose next
// domain is below qname, or the wildcard-expanded form — the "*.ce" record
// whose bitmap lacks QTYPE/CNAME AND an NSEC covering the literal qname (§5.4
// second bullet: both parts of the proof MUST be validated).
func nsecProvesNODATA(verified []*dns.NSEC, normalizedQname string, qtype uint16) bool {
	for _, nsec := range verified {
		if dns.EqualName(nsec.Header().Name, normalizedQname) {
			if isAncestorDelegationBitmap(nsec) {
				if qtype == dns.TypeDS && !slices.Contains(nsec.TypeBitMap, dns.TypeDS) {
					return true
				}
				continue
			}
			if !bitmapHasType(nsec.TypeBitMap, qtype) {
				return true
			}
			continue
		}
		if !nsecDeniesNothingBelow(nsec, normalizedQname) && nsecProvesENT(nsec, normalizedQname) {
			return true
		}
		if !matchesNSECDenial(nsec, normalizedQname, qtype, "NODATA") {
			continue
		}
		// RFC 4035 §5.4: the wildcard NODATA proof requires an NSEC covering
		// the literal qname in addition to the wildcard record — the
		// wildcard record itself never doubles as the covering proof, so a
		// lone replayed wildcard NSEC validates nothing.
		if isWildcardDenialOwner(nsec, normalizedQname) && !hasNSECCovering(verified, normalizedQname, nsec) {
			continue
		}
		return true
	}
	return false
}

// isWildcardDenialOwner reports whether the NSEC is the wildcard-owner record
// of the RFC 4035 §5.4 wildcard NODATA proof: owner "*.ancestor" with qname
// below the ancestor (never the qname itself).
func isWildcardDenialOwner(nsec *dns.NSEC, normalizedQname string) bool {
	owner := nsec.Header().Name
	return strings.HasPrefix(owner, "*.") && dnsutil.IsBelow(owner[2:], normalizedQname) &&
		!dns.EqualName(owner, normalizedQname)
}

// hasNSECCovering reports whether a verified NSEC covers qname — qname
// strictly inside (owner, next) proves the name itself does not exist
// (RFC 4035 §5.4).  skip (the wildcard record of a NODATA proof) and any
// identical interval never count: §5.4 needs both proofs from distinct
// records.  DNAME-bit owners are also skipped: RFC 6840 §4.1 bars an NSEC
// with the DNAME bit set from proving the nonexistence of subdomains of its
// owner, and a DNAME at the covering record's owner occludes qname.
func hasNSECCovering(verified []*dns.NSEC, qname string, skip *dns.NSEC) bool {
	for _, nsec := range verified {
		if skip != nil && dns.EqualName(nsec.Header().Name, skip.Header().Name) &&
			dns.EqualName(nsec.NextDomain, skip.NextDomain) {
			continue
		}
		if nsecDeniesNothingBelow(nsec, qname) {
			continue
		}
		if isDomainInRange(qname, nsec.Header().Name, nsec.NextDomain) {
			return true
		}
	}
	return false
}

// nsecProvesNXDOMAIN implements RFC 4035 §5.4 over the whole verified NSEC
// set: (1) an NSEC covering the qname (and not proving it an empty
// non-terminal) proves it does not exist, and (2) an NSEC covering
// "*."+closest-encloser proves no wildcard could have matched (and no exact
// wildcard NSEC contradicts NXDOMAIN).
func nsecProvesNXDOMAIN(verified []*dns.NSEC, qname string) bool {
	for _, nsec := range verified {
		owner, next := nsec.Header().Name, nsec.NextDomain
		if !isDomainInRange(qname, owner, next) {
			continue
		}
		// An empty non-terminal exists without records; it is NODATA, never NXDOMAIN.
		if nsecProvesENT(nsec, qname) {
			return false
		}
		// RFC 6840 §4.1: a DNAME at the covering record's owner occludes
		// everything below it — this NSEC proves nothing about qname.
		if nsecDeniesNothingBelow(nsec, qname) {
			continue
		}
		wildcard := wildcardAtEncloser(nsecClosestEncloser(qname, nsec))
		// An exact wildcard match contradicts NXDOMAIN.
		for _, other := range verified {
			if dns.EqualName(other.Header().Name, wildcard) {
				return false
			}
		}
		// The same DNAME bar applies when the covering NSEC spans the
		// wildcard: the wildcard name is a subdomain of its owner.
		if isDomainInRange(wildcard, owner, next) && !nsecDeniesNothingBelow(nsec, wildcard) {
			return true
		}
		for _, other := range verified {
			if nsecDeniesNothingBelow(other, wildcard) {
				continue
			}
			if isDomainInRange(wildcard, other.Header().Name, other.NextDomain) {
				return true
			}
		}
	}
	return false
}

// nsecProvesENT reports whether the NSEC proves name is an empty non-terminal
// (covered by the interval, while NextDomain is a proper descendant of name).
func nsecProvesENT(nsec *dns.NSEC, name string) bool {
	return isDomainInRange(name, nsec.Header().Name, nsec.NextDomain) &&
		isSubDomain(name, nsec.NextDomain)
}

// nsecClosestEncloser returns the closest encloser of qname implied by a
// covering NSEC: the longest ancestor of qname shared with either the owner
// or next-domain name (RFC 4035 §5.4 / RFC 4592).
func nsecClosestEncloser(qname string, nsec *dns.NSEC) string {
	labels := max(sharedRightLabels(qname, nsec.Header().Name), sharedRightLabels(qname, nsec.NextDomain))
	return lastNLabels(qname, labels)
}

// wildcardAtEncloser returns the name of the wildcard directly below encloser
// ("*." for the root encloser, never "*..").
func wildcardAtEncloser(encloser string) string {
	encloser = dnsutil.Canonical(encloser)
	if encloser == "." {
		return "*."
	}
	return "*." + encloser
}

// isWildcardExpansion reports whether sig covers an RRset expanded from a
// wildcard (owner has more labels than sig.Labels, excluding a literal "*."
// label per RFC 4035 §5.3.4).
func isWildcardExpansion(sig *dns.RRSIG) bool {
	if sig == nil {
		return false
	}
	name := dnsutil.Canonical(sig.Header().Name)
	labels := countLabels(name)
	if strings.HasPrefix(name, "*.") {
		labels--
	}
	return int(sig.Labels) < labels
}

// provesWildcardExpansion verifies RFC 4035 §5.3.4 / RFC 5155 §8.8: for a
// wildcard-expanded RRset, the authority section must prove no closer match
// exists for the expanded owner name than the wildcard at sig.Labels.
func provesWildcardExpansion(sig *dns.RRSIG, verifiedNSEC []*dns.NSEC, verifiedNSEC3 []*dns.NSEC3, budget *workBudget) (optOut, ok bool) {
	owner := dnsutil.Canonical(sig.Header().Name)
	ce := lastNLabels(owner, int(sig.Labels))
	nextCloser := lastNLabels(owner, int(sig.Labels)+1)

	for _, n := range verifiedNSEC {
		if nsecDeniesNothingBelow(n, owner) {
			continue
		}
		if isDomainInRange(owner, n.Header().Name, n.NextDomain) && nsecClosestEncloser(owner, n) == ce {
			return false, true
		}
	}
	if len(verifiedNSEC3) > 0 && nsec3ParamsConsistent(verifiedNSEC3) {
		p := verifiedNSEC3[0]
		h := nsec3HashNameWithBudget(nextCloser, p.Hash, p.Iterations, p.Salt, budget)
		if h != "" {
			for _, n := range verifiedNSEC3 {
				nOwner := nsec3HashLabel(n.Header().Name)
				nNext := strings.ToLower(n.NextDomain)
				if isDomainInRange(h, nOwner, nNext) {
					return n.Flags&nsec3OptOutFlag != 0, true
				}
			}
		}
	}
	return false, false
}

// bitmapHasType reports whether an NSEC/NSEC3 type bitmap indicates records
// that answer a query for qtype (including CNAME, and handling ANY per RFC 4035).
func bitmapHasType(bitmap []uint16, qtype uint16) bool {
	if qtype == dns.TypeANY {
		return slices.ContainsFunc(bitmap, func(t uint16) bool {
			return t != dns.TypeRRSIG && t != dns.TypeNSEC && t != dns.TypeNXNAME
		})
	}
	return slices.Contains(bitmap, qtype) || slices.Contains(bitmap, dns.TypeCNAME)
}

// bitmapCanDeny reports whether an NSEC/NSEC3 at owner (which is qname or an
// ancestor) is authoritative on the right side of any zone cut or DNAME
// (RFC 6840 §4.1, RFC 4035 §5.2).
func bitmapCanDeny(bitmap []uint16, owner, qname string, qtype uint16) bool {
	apex := slices.Contains(bitmap, dns.TypeSOA)
	delegation := slices.Contains(bitmap, dns.TypeNS) && !apex
	if owner != qname {
		return !delegation && !slices.Contains(bitmap, dns.TypeDNAME)
	}
	if qtype == dns.TypeDS {
		return !apex || qname == "."
	}
	return !delegation
}

// isSubDomain reports whether child is equal to or below parent.
func isSubDomain(parent, child string) bool {
	parent = dnsutil.Canonical(parent)
	child = dnsutil.Canonical(child)
	if parent == "." || parent == child {
		return true
	}
	return dnsutil.IsBelow(parent, child)
}

func countLabels(name string) int {
	name = dnsutil.Canonical(name)
	if name == "." {
		return 0
	}
	return dnsutil.Labels(name)
}

func lastNLabels(name string, n int) string {
	name = dnsutil.Canonical(name)
	if n <= 0 || name == "." {
		return "."
	}
	labels := dnsutil.Split(name)
	if n >= len(labels) {
		return name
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

// verifyNSECsig cryptographically verifies a single NSEC RRset against the
// zone keys — deliberately match-free: for NXDOMAIN the covering record and
// the wildcard proof may be different NSECs, so membership in the verified
// set must not depend on matching the queried name.  Returns the subset of
// rrsigs that verify; len==0 when the RRset does not verify under any key.
func (c *CryptoValidator) verifyNSECsig(nsec *dns.NSEC, rrsigs []*dns.RRSIG, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) []*dns.RRSIG {
	var passed []*dns.RRSIG
	if len(rrsigs) == 0 {
		return passed
	}
	rrset := []dns.RR{nsec}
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
				return passed
			}
			if err := c.VerifyRRset(rrset, sig, key); err == nil {
				passed = append(passed, sig)
				break
			}
		}
	}
	return passed
}

// ProvesNoDSAtDelegation checks the shape an authenticated no-DS denial
// must have at a delegation point when the denial carries a record AT the
// child name: that NSEC/NSEC3 must show the NS bit (the delegation exists)
// without DS (RFC 4035 §5.2) — an ordinary-name NODATA must not mark the
// delegation insecure. When NO record matches the child name the name is
// covered instead: in NSEC3 Opt-Out space that IS the insecure-delegation
// proof (RFC 5155 §9 — opt-out delegations have no NSEC3 of their own), and
// IsResponseValid has already authenticated the covering chain, so the
// denial is accepted as-is. Signature validity is the caller's concern.
func ProvesNoDSAtDelegation(response *dns.Msg, child string) bool {
	child = strings.ToLower(dnsutil.Fqdn(child))
	for _, rr := range response.Ns {
		switch n := rr.(type) {
		case *dns.NSEC:
			if dns.EqualName(n.Header().Name, child) {
				return slices.Contains(n.TypeBitMap, dns.TypeNS) &&
					!slices.Contains(n.TypeBitMap, dns.TypeDS)
			}
		case *dns.NSEC3:
			hash := nsec3HashName(child, n.Hash, n.Iterations, n.Salt)
			if hash == "" {
				continue
			}
			if nsec3HashLabel(n.Header().Name) == strings.ToLower(hash) {
				return slices.Contains(n.TypeBitMap, dns.TypeNS) &&
					!slices.Contains(n.TypeBitMap, dns.TypeDS)
			}
		}
	}
	// No record at the child name — covered (Opt-Out) space: the
	// authenticated covering denial from IsResponseValid suffices.
	return true
}

// HasCompactNXNAME reports whether the response carries the RFC 9824 NXNAME
// signal in any NSEC/NSEC3 type bitmap: the authority returned a compact
// NODATA (NOERROR, empty answer) for a name that does not exist.  Per §5.1
// ("Signaled Response Code Restoration") the resolver should restore the
// NXDOMAIN semantic for such responses.
func HasCompactNXNAME(response *dns.Msg) bool {
	for _, rr := range response.Ns {
		switch nsec := rr.(type) {
		case *dns.NSEC:
			if slices.Contains(nsec.TypeBitMap, dns.TypeNXNAME) {
				return true
			}
		case *dns.NSEC3:
			if slices.Contains(nsec.TypeBitMap, dns.TypeNXNAME) {
				return true
			}
		}
	}
	return false
}

// matchesNSECDenial checks whether an NSEC record proves the requested denial.
func matchesNSECDenial(nsec *dns.NSEC, normalizedQname string, qtype uint16, denialType string) bool {
	// Only "NODATA" reaches here: verifyNSEC routes NXDOMAIN proofs through
	// nsecProvesNXDOMAIN before this helper runs (harvest passes "").
	if denialType != "NODATA" {
		return false
	}
	owner := nsec.Header().Name
	if dns.EqualName(owner, normalizedQname) {
		// RFC 6840 §4.1: an ancestor-delegation bitmap (NS set, SOA clear) at
		// the qname proves NODATA only for DS — all other RRs at the
		// delegation name belong to the child zone, which this parent-side
		// record says nothing about.  DS is the one type the parent is
		// authoritative for (RFC 4035 §5.2), so its absence in the bitmap IS
		// the authenticated no-DS proof.
		if isAncestorDelegationBitmap(nsec) {
			return qtype == dns.TypeDS && !slices.Contains(nsec.TypeBitMap, dns.TypeDS)
		}
		// RFC 6840 §4.3: CNAME bit set means a CNAME exists
		// at this name — NODATA is false.
		if slices.Contains(nsec.TypeBitMap, dns.TypeCNAME) {
			return false
		}
		return !slices.Contains(nsec.TypeBitMap, qtype)
	}
	// RFC 4035 §5.4 / §3.1.3.4: wildcard-expanded NODATA (QNAME does not
	// exist, *.zone exists without QTYPE) is proven by the NSEC at the
	// wildcard owner *.ancestor whose bitmap lacks QTYPE and CNAME.
	if strings.HasPrefix(owner, "*.") && dnsutil.IsBelow(owner[2:], normalizedQname) {
		// RFC 6840 §4.1: a DNAME at the wildcard's parent occludes the
		// subdomain space — this record proves nothing about qname.
		if slices.Contains(nsec.TypeBitMap, dns.TypeDNAME) {
			return false
		}
		return !bitmapHasType(nsec.TypeBitMap, qtype)
	}
	return false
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
	verifiedNSEC3, valid := c.verifyNSEC3(authSigs, nsec3s, verifiedDNSKEYs, normalizedQname, qtype, denialType, budget)
	if valid {
		// RFC 5155 §9.2: an Opt-Out proof is cryptographically valid — the
		// validator SHOULD NOT set the AD bit for such a response. The
		// decision is based on exactly the records the proof relied upon
		// (the RRSIG-verified subset), not on unrelated Opt-Out NSEC3s in
		// the response.
		if hasOptOutInProof(verifiedNSEC3) {
			if log.IsDebug() {
				log.Debugf("SECURITY: NSEC3 Opt-Out proof for %s of %s — AD suppressed (RFC 5155 §9.2)", denialType, qname)
			}
			return true, true, asProofRRs(verifiedNSEC3), nil
		}
		return true, false, asProofRRs(verifiedNSEC3), nil
	}
	if budget != nil && budget.cryptoOps <= 0 {
		return false, false, nil, ErrLimitExceeded
	}
	if len(nsec3s) > 0 {
		return false, false, nil, fmt.Errorf("%w: NSEC3 records present but do not prove %s of %s (type=%s)", ErrMissingNSEC, denialType, qname, dns.TypeToString[qtype])
	}

	return false, false, nil, fmt.Errorf("%w: no signed NSEC/NSEC3 for %s", ErrMissingNSEC, denialType)
}

func (c *CryptoValidator) isNODATAValid(response *dns.Msg, qname string, qtype uint16, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, err error) {
	return c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NODATA", newWorkBudget())
}

// harvestVerifiedDenials returns the signature-verified NSEC and NSEC3 records
// from a response's authority section (used for wildcard expansion proofs and
// RFC 8198 §5.3 aggressive negative caching).
func (c *CryptoValidator) harvestVerifiedDenials(response *dns.Msg, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) ([]*dns.NSEC, []*dns.NSEC3) {
	authSigs := CollectRRSIGs(response.Ns, response.Extra)
	verifiedNSEC, _ := c.verifyNSEC(authSigs, findNSEC(response.Ns), verifiedDNSKEYs, "", 0, "", budget)    // _ = bool: harvest collects verified records only
	verifiedNSEC3, _ := c.verifyNSEC3(authSigs, findNSEC3(response.Ns), verifiedDNSKEYs, "", 0, "", budget) // _ = bool: harvest collects verified records only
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

// ── Delegation / opt-out helpers ─────────────────────────────────────────────

// isAncestorDelegation checks whether an NSEC record is an ancestor
// delegation record per RFC 6840 §4.1.  An NSEC with NS=1, SOA=0, and
// signer shorter than the owner name represents a delegation point from
// an ancestor zone — it MUST NOT be used to prove non-existence below
// that zone cut.  sigs must be the subset that cryptographically verified
// under the caller's trusted keys (verifyNSECsig's return) — judging on
// raw response signatures lets a replayed decoy RRSIG (SignerName == owner)
// defeat the scan.
func isAncestorDelegation(nsec *dns.NSEC, sigs []*dns.RRSIG) bool {
	if !isAncestorDelegationBitmap(nsec) {
		return false
	}
	// RFC 6840 §4.1 third condition: an NSEC is an ancestor-delegation NSEC
	// only when its RRSIG was signed ABOVE the owner (signer strictly
	// shorter). An NS-without-SOA NSEC signed by its own zone is not an
	// ancestor delegation and may still prove non-existence — without this
	// condition the filter is over-aggressive and turns valid proofs into
	// false bogus.
	owner := dnsutil.Fqdn(nsec.Header().Name)
	for _, sig := range sigs {
		if dns.EqualName(sig.SignerName, owner) {
			return false
		}
		if dnsutil.IsBelow(dnsutil.Fqdn(sig.SignerName), owner) {
			return true
		}
	}
	return false
}

func isAncestorDelegationBitmap(nsec *dns.NSEC) bool {
	hasNS := slices.Contains(nsec.TypeBitMap, dns.TypeNS)
	hasSOA := slices.Contains(nsec.TypeBitMap, dns.TypeSOA)
	return hasNS && !hasSOA
}

// nsecDeniesNothingBelow reports whether the NSEC's type bitmap forbids using
// the record to prove the nonexistence of names strictly below its owner —
// the RFC 6840 §4.1 DNAME rule: a DNAME at the owner redirects (occludes) the
// whole subdomain space, so the record proves nothing about subnames.  An
// exact match at the owner itself is unaffected (RFC 6672 §5.3.2 — the DNAME
// bit only asserts the DNAME RRset exists).
func nsecDeniesNothingBelow(nsec *dns.NSEC, name string) bool {
	if !slices.Contains(nsec.TypeBitMap, dns.TypeDNAME) {
		return false
	}
	owner := dnsutil.Fqdn(nsec.Header().Name)
	return dnsutil.IsBelow(owner, name) && !dns.EqualName(owner, name)
}

// nsecRRsetKey builds a canonical RRset identity for TTL capping. Mirror of
// server/resolver/rrsetKey (same package layout would share it): RFC 3597
// unknown types have no entry in dns.TypeToString and would otherwise
// collapse distinct RRsets into a single "name/" key, and raw owner names
// would not match RRSIGs that differ from the data record only in case.
// Callers must pass the name already canonicalized (once per section).
func nsecRRsetKey(name string, typ uint16) string {
	return name + "/" + strconv.Itoa(int(typ))
}

// CapValidatedTTL applies the RFC 4035 §5.3.3 TTL cap to validated RRsets.
// The TTL of each authenticated RRset MUST not exceed the minimum of:
//  1. The RRset's TTL as received
//  2. The RRSIG's TTL as received
//  3. The RRSIG's Original TTL field
//  4. The RRSIG's Signature Expiration minus current time
//
// This function iterates over all sections and applies the cap by mapping
// each RRSIG to its covered RRset.  RRsets without matching RRSIGs are
// left unchanged.
func CapValidatedTTL(answer, authority, additional []dns.RR) {
	now := uint32(log.NowUnix()) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
	for _, sections := range [][]dns.RR{answer, authority, additional} {
		// Canonicalize each owner name once per section — dnsutil.Canonical
		// allocates (strings.Map), and the same name is keyed twice per RRset
		// below.
		canonName := make(map[string]string)
		canon := func(name string) string {
			if c, ok := canonName[name]; ok {
				return c
			}
			c := dnsutil.Canonical(name)
			canonName[name] = c
			return c
		}
		rrsigMap := map[string][]*dns.RRSIG{}
		for _, rr := range sections {
			if sig, ok := rr.(*dns.RRSIG); ok {
				// RFC 4035 §5.3.3: cap the RRSIG's own TTL as well so
				// inflated RRSIG header TTLs cannot outlive OrigTTL or
				// signature expiration.
				if sig.OrigTTL > 0 && sig.OrigTTL < sig.Hdr.TTL {
					sig.Hdr.TTL = sig.OrigTTL
				}
				if serialLess(now, sig.Expiration) {
					if r := sig.Expiration - now; r < sig.Hdr.TTL {
						sig.Hdr.TTL = r
					}
				}
				k := nsecRRsetKey(canon(sig.Header().Name), sig.TypeCovered)
				rrsigMap[k] = append(rrsigMap[k], sig)
			}
		}
		for _, rr := range sections {
			if _, isRRSIG := rr.(*dns.RRSIG); isRRSIG {
				continue
			}
			hdr := rr.Header()
			k := nsecRRsetKey(canon(hdr.Name), dns.RRToType(rr))
			sigs := rrsigMap[k]
			if len(sigs) == 0 {
				continue
			}
			minTTL := hdr.TTL
			for _, sig := range sigs {
				if sig.Header().TTL < minTTL {
					minTTL = sig.Header().TTL
				}
				if sig.OrigTTL < minTTL {
					minTTL = sig.OrigTTL
				}
				if sig.Expiration > now {
					if r := sig.Expiration - now; r < minTTL {
						minTTL = r
					}
				}
			}
			hdr.TTL = minTTL
		}
	}
}

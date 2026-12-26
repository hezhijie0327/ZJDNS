// Response validation: the answer-section walk with its per-RRset
// verified/skipped classification, synthesized-CNAME/DNAME handling, and
// the RFC 4035 §5.3.3 validated-TTL cap.

package dnssec

import (
	"errors"
	"fmt"
	"strconv"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"

	"codeberg.org/miekg/dns/dnsutil"
)

// IsResponseValid performs full cryptographic DNSSEC validation of a
// response. It expects the zone's verified DNSKEY to be provided.
//
// Returns (validated, adSuppressed, proof, error). If error is non-nil, validation
// failed. validated=true means the proof cryptographically holds (trust
// chains may rely on it); adSuppressed=true means the response is NOT
// eligible for the AD bit despite that — an NSEC3 Opt-Out proof (RFC 5155
// §9.2) — so a response builder MUST NOT assert AD. proof carries the
// RRSIG-verified NSEC/NSEC3 records behind a validated denial (or wildcard
// expansion) — the input RFC 8198 aggressive negative caching needs, since
// the raw authority section may hold unverified extras.
//
// RFC 4035 §5.3/§5.5: an answer RRset whose RRSIG signer lies outside the
// verified key set cannot be verified here and must not survive into a
// validated response — such RRsets (and their RRSIGs) are STRIPPED from the
// answer; when the question's own QTYPE RRset (or the chain-step CNAME at
// the qname) is one of them, the level fails outright.
func (c *CryptoValidator) IsResponseValid(response *dns.Msg, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, err error) {
	v, s, p, _, err := c.IsResponseValidWithSigs(response, verifiedDNSKEYs)
	return v, s, p, err
}

// IsResponseValidWithSigs is IsResponseValid with the signature set that
// actually verified — the ML-DSA-44 downgrade guard's input (draft §8.2).
func (c *CryptoValidator) IsResponseValidWithSigs(response *dns.Msg, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, verifiedSigs []*dns.RRSIG, err error) {
	if response == nil || len(verifiedDNSKEYs) == 0 {
		return false, false, nil, nil, nil
	}

	budget := newWorkBudget()
	rcode := response.Rcode
	if rcode == dns.RcodeSuccess && len(response.Answer) > 0 {
		skipped, v, s, verifiedSigs, err := c.isAnswerSectionValidWithBudget(response.Answer, response.Extra, verifiedDNSKEYs, budget)
		if !v {
			return v, s, nil, verifiedSigs, err
		}
		if len(skipped) > 0 {
			// RFC 4035 §5.5: every RRset in a signed zone's answer must be
			// authenticated.  Strip what the keys in scope cannot verify; the
			// remaining answer is fully authenticated, so the §3.2.3 AD
			// suppression no longer applies to it.
			if primaryRRsetSkipped(skipped, response.Question) {
				qname := ""
				qtype := uint16(0)
				if len(response.Question) > 0 {
					qname = response.Question[0].Header().Name
					qtype = dns.RRToType(response.Question[0])
				}
				return false, false, nil, verifiedSigs, fmt.Errorf("%w: answer RRset %s/%s cannot be verified with the zone's keys (signer outside the verified set)",
					ErrBogusSignature, qname, dns.TypeToString[qtype])
			}
			response.Answer = stripSkippedAnswerRRsets(response.Answer, skipped)
			s = false
			if log.IsDebug() {
				log.Debugf("SECURITY: stripped %d unverified cross-zone answer RRset(s) — response stays validated", len(skipped))
			}
		}
		// Harvest signature-verified NSEC/NSEC3 from Authority once: used both
		// for RFC 4035 §5.3.4 / RFC 5155 §8.8 wildcard expansion proofs and
		// RFC 8198 §5.3 aggressive negative caching.
		verifiedNSEC, verifiedNSEC3 := c.harvestVerifiedDenials(response, verifiedDNSKEYs, budget)
		for _, sig := range verifiedSigs {
			if !isWildcardExpansion(sig) {
				continue
			}
			optOut, ok := provesWildcardExpansion(sig, verifiedNSEC, verifiedNSEC3, budget)
			if !ok {
				if budget.cryptoOps <= 0 {
					return false, false, nil, verifiedSigs, ErrLimitExceeded
				}
				return false, false, nil, verifiedSigs, fmt.Errorf("%w: %s", ErrWildcardUnproven, sig.Header().Name)
			}
			if optOut {
				s = true
			}
		}
		return v, s, mergeProofRRs(verifiedNSEC, verifiedNSEC3), verifiedSigs, err
	}

	// Extract the queried name and type for denial-of-existence validation.
	// DNS servers echo the question back in the response, so it should be present.
	qname := ""
	qtype := uint16(0)
	if len(response.Question) > 0 {
		qname = response.Question[0].Header().Name
		qtype = dns.RRToType(response.Question[0])
	}

	if rcode == dns.RcodeNameError {
		v, s, proof, err := c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NXDOMAIN", budget)
		return v, s, proof, denialSigs(proof), err
	}

	// NODATA (NOERROR with no answer and NSEC)
	if rcode == dns.RcodeSuccess && len(response.Answer) == 0 {
		v, s, proof, err := c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NODATA", budget)
		return v, s, proof, denialSigs(proof), err
	}

	return false, false, nil, nil, nil
}

// denialSigs extracts the RRSIGs from a validated denial proof — the proof
// carries the RRSIGs that authenticated the NSEC/NSEC3 records.
func denialSigs(proof []dns.RR) []*dns.RRSIG {
	var out []*dns.RRSIG
	for _, rr := range proof {
		if sig, ok := rr.(*dns.RRSIG); ok {
			out = append(out, sig)
		}
	}
	return out
}

func (c *CryptoValidator) isAnswerSectionValidWithBudget(answer, extra []dns.RR, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) (skipped []rrsetKey, validated, adSuppressed bool, verifiedSigs []*dns.RRSIG, err error) {
	// Group records by owner name and type.
	groups := groupRRset(answer)
	allRRSIGs := CollectRRSIGs(answer, extra)
	synthesizedCNAMEs := findSynthesizedCNAMEs(groups)

	// RFC 6840 §4.1: the response is authenticated only if EVERY answer
	// RRset validates; a single valid RRset does not authenticate the rest.
	// DNAME-synthesized CNAMEs carry no RRSIG (RFC 6672 §5.3.1) and are
	// authenticated via their covering DNAME RRset.
	type groupKey = rrsetKey
	sigsPerGroup := make(map[groupKey][]*dns.RRSIG, len(groups))
	signedCount := 0
	for key, group := range groups {
		if len(group) == 0 || dns.RRToType(group[0]) == dns.TypeRRSIG || synthesizedCNAMEs[key] {
			continue
		}
		sigs := FindRRSIGs(allRRSIGs, group[0].Header().Name, dns.RRToType(group[0]))
		sigsPerGroup[key] = sigs
		if len(sigs) > 0 {
			signedCount++
		}
	}
	if signedCount == 0 {
		return nil, false, false, nil, ErrMissingRRSIG
	}

	// Index usable zone keys by key tag (slice per tag so RFC 4034 App. B
	// 16-bit key-tag collisions never overwrite an earlier key).
	keyTagIdx := make(map[uint16][]*dns.DNSKEY, len(verifiedDNSKEYs))
	for _, key := range verifiedDNSKEYs {
		if !isUsableZoneKey(key) {
			continue
		}
		tag := key.KeyTag()
		keyTagIdx[tag] = append(keyTagIdx[tag], key)
	}

	var anyValidated bool
	var skippedGroups []rrsetKey
	for key, group := range groups {
		if len(group) == 0 {
			continue
		}
		header := group[0].Header()
		if dns.RRToType(group[0]) == dns.TypeRRSIG || synthesizedCNAMEs[key] {
			continue
		}
		sigs := sigsPerGroup[key]
		if len(sigs) == 0 {
			if log.IsDebug() {
				log.Debugf("SECURITY: unsigned RRset %s/%s in signed response", header.Name, dns.TypeToString[dns.RRToType(group[0])])
			}
			return nil, false, false, nil, fmt.Errorf("%w: unsigned RRset %s/%s in signed response", ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}

		var groupValidated bool
		var unsupportedAlgErr, timingErr error
		for _, sig := range sigs {
			for _, key := range keyTagIdx[sig.KeyTag] {
				if key.Algorithm != sig.Algorithm {
					continue
				}
				if err := budget.spendCrypto(); err != nil {
					return nil, false, false, nil, err
				}
				if err := c.VerifyRRset(group, sig, key); err == nil {
					anyValidated = true
					groupValidated = true
					verifiedSigs = append(verifiedSigs, sig)
					if log.IsDebug() {
						log.Debugf("SECURITY: validated %s/%s with key_tag=%d", header.Name, dns.TypeToString[dns.RRToType(group[0])], sig.KeyTag)
					}
					break
				} else if errors.Is(err, ErrUnsupportedAlgorithm) {
					unsupportedAlgErr = err
				} else if errors.Is(err, ErrSignatureExpired) || errors.Is(err, ErrSignatureNotYet) {
					timingErr = err
				}
			}
			if groupValidated {
				break
			}
		}

		// An RRset with RRSIGs whose key tags don't match any verified DNSKEY
		// indicates either a bogus signature, a zone cut (child zone keys),
		// or a cross-zone CNAME target (e.g. an A record signed by a CDN
		// zone's keys that is completely unrelated to the current zone).
		if !groupValidated {
			crossZone := true
			for _, sig := range sigs {
				fqSigner := dnsutil.Fqdn(sig.SignerName)
				for _, key := range verifiedDNSKEYs {
					fqKeyZone := dnsutil.Fqdn(key.Header().Name)
					if dnsutil.IsBelow(fqKeyZone, fqSigner) {
						crossZone = false
						break
					}
				}
				if !crossZone {
					break
				}
			}
			if crossZone {
				// RFC 4035 §5.3/§5.5: the keys in scope cannot verify this
				// RRset, so it must not survive into a validated response —
				// the caller strips it (and the AD bit keeps its ordinary
				// meaning over the remaining, fully authenticated answer).
				skippedGroups = append(skippedGroups, key)
				if log.IsDebug() {
					log.Debugf("SECURITY: unverifiable %s/%s — RRSIG signer is not in verified zone", header.Name, dns.TypeToString[dns.RRToType(group[0])])
				}
				continue
			}
			if unsupportedAlgErr != nil {
				return nil, false, false, nil, unsupportedAlgErr
			}
			if timingErr != nil {
				return nil, false, false, nil, timingErr
			}
			return nil, false, false, nil, fmt.Errorf("%w: no matching DNSKEY for RRSIG over %s/%s (key tags in RRSIGs do not match verified zone keys)",
				ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}
	}

	if !anyValidated {
		return nil, false, false, nil, fmt.Errorf("%w: no answer RRset could be cryptographically verified", ErrBogusSignature)
	}
	return skippedGroups, true, len(skippedGroups) > 0, verifiedSigs, nil
}

// primaryRRsetSkipped reports whether a skipped (unverifiable) RRset is the
// question's own QTYPE RRset or the chain-step CNAME at the qname — the
// records the answer exists to deliver.  Stripping them would serve a
// validated response that answers nothing, so the level fails instead.
func primaryRRsetSkipped(skipped []rrsetKey, question []dns.RR) bool {
	if len(question) == 0 {
		return false
	}
	qname := dnsutil.Canonical(question[0].Header().Name)
	qtype := dns.RRToType(question[0])
	for _, k := range skipped {
		if k.name == qname && (k.rrtype == qtype || k.rrtype == dns.TypeCNAME) {
			return true
		}
	}
	return false
}

// stripSkippedAnswerRRsets removes the skipped RRsets and their covering
// RRSIGs from the answer (RFC 4035 §3.1.1: RRSIGs travel with their RRset —
// an orphan signature must not linger behind for DO=1 clients).
func stripSkippedAnswerRRsets(answer []dns.RR, skipped []rrsetKey) []dns.RR {
	skip := make(map[rrsetKey]struct{}, len(skipped))
	for _, k := range skipped {
		skip[k] = struct{}{}
	}
	out := answer[:0]
	for _, rr := range answer {
		if _, dropped := skip[keyOfRR(rr)]; dropped {
			continue
		}
		out = append(out, rr)
	}
	return out
}

// findSynthesizedCNAMEs identifies CNAME RRsets in groups that match a DNAME
// substitution present in the same answer section (RFC 6672 §5.3.1: synthesized
// CNAMEs are not signed; the covering DNAME RRset is).
func findSynthesizedCNAMEs(groups map[rrsetKey][]dns.RR) map[rrsetKey]bool {
	var synth map[rrsetKey]bool
	for key, group := range groups {
		if key.rrtype != dns.TypeCNAME || len(group) != 1 {
			continue
		}
		cname, ok := group[0].(*dns.CNAME)
		if !ok {
			continue
		}
		if target, matched := dnameSubstitutionTarget(groups, key.name); matched &&
			dnsutil.Canonical(cname.Target) == target {
			if synth == nil {
				synth = make(map[rrsetKey]bool)
			}
			synth[key] = true
		}
	}
	return synth
}

// dnameSubstitutionTarget returns the RFC 6672 §2.2 redirected target for name
// if groups contains a DNAME at a proper ancestor of name.
func dnameSubstitutionTarget(groups map[rrsetKey][]dns.RR, name string) (string, bool) {
	name = dnsutil.Canonical(name)
	for n := countLabels(name) - 1; n > 0; n-- {
		owner := lastNLabels(name, n)
		if dnameSet := groups[rrsetKey{name: owner, rrtype: dns.TypeDNAME}]; len(dnameSet) > 0 {
			if d, ok := dnameSet[0].(*dns.DNAME); ok {
				prefix := name[:len(name)-len(owner)]
				return dnsutil.Canonical(prefix + dnsutil.Fqdn(d.Target)), true
			}
		}
	}
	return "", false
}

// serialLess reports whether a precedes b in RFC 1982 §2 serial-number
// arithmetic (a is before b when the forward difference b-a is less than
// 2^31, taking wraparound into account).
func serialLess(a, b uint32) bool {
	return (a < b && b-a < 1<<31) || (a > b && a-b > 1<<31)
}

// KeyTags precomputes the RFC 4034 App. B key tag of each key once —
// KeyTag() re-derives the digest on every call, so a sig×key matching
// loop would otherwise pay len(sigs)×len(keys) digest computations.
func KeyTags(keys []*dns.DNSKEY) []uint16 {
	tags := make([]uint16, len(keys))
	for i, k := range keys {
		tags[i] = k.KeyTag()
	}
	return tags
}

func groupRRset(rrs []dns.RR) map[rrsetKey][]dns.RR {
	groups := make(map[rrsetKey][]dns.RR, len(rrs)/2)
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		h := rr.Header()
		// Canonicalise the owner: RFC 4343-legal mixed-case owner names
		// (0x20 encoding) would otherwise split one RRset into two groups,
		// both failing RRSIG verification (an RRset must be complete for
		// verification) → false "bogus" on case-preserving servers.
		key := rrsetKey{name: dnsutil.Canonical(h.Name), rrtype: dns.RRToType(rr)}
		groups[key] = append(groups[key], rr)
	}
	return groups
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
				// RFC 4034 §3.1.5: expiration comparisons MUST use RFC 1982
				// serial-number arithmetic — the same discipline the RRSIG's
				// own TTL cap above follows (plain < / > misbehaves near the
				// 2106 wraparound).
				if serialLess(now, sig.Expiration) {
					if r := sig.Expiration - now; r < minTTL {
						minTTL = r
					}
				}
			}
			hdr.TTL = minTTL
		}
	}
}

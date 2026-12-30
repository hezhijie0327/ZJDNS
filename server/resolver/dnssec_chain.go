package resolver

import (
	"context"
	"errors"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// dnssecChain tracks the cryptographic trust chain state during recursive
// resolution. At each delegation level, verified parent DNSKEYs and child DS
// records are used to authenticate the child zone's DNSKEYs.
type dnssecChain struct {
	childDS     []*dns.DS
	zoneDNSKEYs []*dns.DNSKEY
	lastEDECode uint16 // EDE code for the most recent validation failure
	// lastSigner / lastKeyTag mirror lastEDECode with the RFC 6840 §3.1
	// failure identity: the RRSIG signer zone and failing key tag of the most
	// recent validation failure ("" / 0 when the failure had no RRSIG
	// context).  Cleared together with lastEDECode on a clean validation.
	// levelValidationFailed reports that THIS level's DNSSEC validation was
	// attempted and failed (bogus) — as opposed to a clean insecure level
	// with nothing to verify.  isValidWithDNSSEC resets it at entry; the
	// MQTYPE cache-warm gate consumes it right after the call (a bogus
	// level must not warm QTx records — lastEDECode is NOT a usable signal:
	// the plain bogus flavors return false without writing it).
	levelValidationFailed bool
	// adSuppressed is sticky across the walk (RFC 5155 §9.2 / RFC 4035
	// §3.2.3): any level whose proof verified but whose AD eligibility the
	// RFC denies sets it — the QueryResult carries it to the response
	// builders so the AD bit stays off while the walk stays validated.
	adSuppressed           bool
	lastSigner             string
	lastKeyTag             uint16
	zoneCutDetected        bool // set when answer RRSIGs are signed by a child zone's keys
	dsPresentButUnverified bool // DS records found but RRSIG verification failed
	// forceTCP is the walk's transport posture (the poisonguard restart puts
	// the whole walk on TCP).  The validation sub-queries — DS and DNSKEY —
	// inherit it through the chain: an injection that moved the walk to TCP
	// would otherwise still own the UDP path the chain of trust rides.
	forceTCP bool

	// verifyMemo caches the IsResponseValid outcome for the response of the
	// CURRENT delegation level: isValidWithDNSSEC runs at the level gate
	// (recursive.go) and isDNSSECValid re-ran the same full crypto
	// verification via processAnswerWithDNSSEC — twice the RRSA/ECDSA
	// verify cost per level on every signed-zone walk.  The response
	// pointer identifies the level's response (a new *dns.Msg per level);
	// the keys slice is compared by identity (chain.zoneDNSKEYs is not
	// mutated between the two call sites of one level).
	verifyMemo dnssecVerifyMemo
}

// dnssecVerifyMemo is the per-level verification cache (see dnssecChain).
type dnssecVerifyMemo struct {
	response     *dns.Msg
	keys         []*dns.DNSKEY
	valid        bool
	adSuppressed bool
	err          error
}

// errDNSKEYSelfSign is returned by verifyDNSKEYWithDS when the child zone's
// DNSKEY RRset is not signed by the DS-matched key (RFC 4035 §5.2).  A DS
// digest match proves only ONE key belongs to the zone; without the matched
// key's signature over the entire RRset, an attacker who can inject the
// DNSKEY response could append a rogue key and validate forged answers with
// it (CryptoValidator.IsResponseValid accepts any key in the slice).
var errDNSKEYSelfSign = errors.New("DNSKEY RRset not signed by DS-matched key")

// dnssecFailureIdentity extracts the RFC 6840 §3.1 bad-cache identity — the
// signer zone (RRSIG Signer Name) and failing key tag — from the response at
// validation-failure time.  The answer's RRSIGs covering the questioned
// RRset name the signer that CLAIMED it; when the response carries no RRSIG
// for the question (missing signatures), the identity degrades to the zone
// the walk expected to sign it, with no key tag.
func dnssecFailureIdentity(response *dns.Msg, question Question, currentDomain string) (signer string, keyTag uint16) {
	if response != nil && len(response.Answer) > 0 {
		allSigs := dnssec.CollectRRSIGs(response.Answer)
		if sigs := dnssec.FindRRSIGs(allSigs, question.Name, question.Qtype); len(sigs) > 0 {
			sig := sigs[0]
			return dnsutil.Canonical(dnsutil.Fqdn(sig.SignerName)), sig.KeyTag
		}
	}
	return zdnsutil.Canonical(dnsutil.Fqdn(currentDomain)), 0
}

func (r *Recursive) isValidWithDNSSEC(response *dns.Msg, currentDomain string, chain *dnssecChain) bool {
	chain.levelValidationFailed = false // per-level signal, never sticky
	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return false // validation disabled — not a failure
	}
	if crypto.TrustPointDeleted() {
		// RFC 5011 §5: the root trust point is deleted (every tracked
		// anchor revoked or removed) — data at and below it reads
		// INSECURE, "as if the trust point was never configured".  Clear
		// the chain's verification state so no level classifies a
		// delegation bogus off a deleted anchor set.
		chain.zoneDNSKEYs = nil
		chain.childDS = nil
		chain.dsPresentButUnverified = false
		chain.lastEDECode = 0
		chain.lastSigner, chain.lastKeyTag = "", 0
		return false
	}
	// Extract DNSKEY records from the response
	dnskeyRecords := dnssec.FindDNSKEYs(response.Answer)
	dnskeyRecords = append(dnskeyRecords, dnssec.FindDNSKEYs(response.Extra)...)

	// If the response came from a zone with known DNSKEYs, verify the answer
	if len(chain.zoneDNSKEYs) > 0 && len(response.Answer) > 0 {
		validated, adSuppressed, valErr := r.verifyResponseOnce(chain, response, currentDomain, chain.zoneDNSKEYs)
		if validated {
			// Clear any EDE a previous delegation level left behind.
			chain.lastEDECode = 0
			chain.lastSigner, chain.lastKeyTag = "", 0
			if adSuppressed {
				chain.adSuppressed = true // RFC 5155 §9.2
			}
			return true
		}
		if valErr != nil {
			if log.IsDebug() {
				log.Debugf("SECURITY: DNSSEC validation failed: %v", valErr)
			}
		}
		// Known zone keys and the verification failed — bogus, not unsigned.
		chain.levelValidationFailed = true
	}

	// Verify newly discovered DNSKEY records using parent DS or self-signature
	if len(dnskeyRecords) > 0 {
		allSigs := dnssec.CollectRRSIGs(response.Answer, response.Ns, response.Extra)
		dnskeyRRSIGs := dnssec.FindRRSIGs(allSigs, dnsutil.Fqdn(currentDomain), dns.TypeDNSKEY)

		// Verify using parent DS if available (delegation point).  The DS
		// match AND the matched key's signature over the whole RRset must
		// both hold (RFC 4035 §5.2) — see verifyDNSKEYWithDS.
		if len(chain.childDS) > 0 {
			if matchedKey, err := verifyDNSKEYWithDS(crypto, chain.childDS, dnskeyRecords, dnskeyRRSIGs); err == nil && matchedKey != nil {
				chain.zoneDNSKEYs = dnskeyRecords
				// RFC 4035 §5.3.3 (four-part cap) + the parent-DS tightening
				// the chain side applies: a key set proven by the delegation
				// DS lives no longer than that DS's own TTL — after a DS
				// removal the old keys must stop validating within the DS
				// lifetime.
				crypto.CacheZoneKeysWithCap(currentDomain, dnskeyRecords, dnskeyRRSIGs, dnssec.MinDSTTL(chain.childDS))
				if log.IsDebug() {
					log.Debugf("SECURITY: verified zone DNSKEY for %s via DS match (key_tag=%d)", currentDomain, matchedKey.KeyTag())
				}

				// Now verify the answer with the newly verified keys.  The
				// draft §8.2 guard rides the shared helper: this sink holds
				// chain.childDS (the authenticated DS that just proved the
				// keys), so a classical-only answer under an alg-18-advertising
				// DS is a downgrade, never a validated level.
				if len(response.Answer) > 0 {
					validated, adSuppressed, _, _, valErr := r.validateWithDowngradeGuard(response, dnskeyRecords, chain.childDS)
					if valErr != nil {
						if log.IsDebug() {
							log.Debugf("SECURITY: response validation failed for %s: %v", currentDomain, valErr)
						}
					}
					if validated && adSuppressed {
						chain.adSuppressed = true // RFC 5155 §9.2 — validated, AD-ineligible
					}
					// The known-key attempt above may have failed before this
					// DS-verified recovery (DNSKEY rollover) — the level
					// ultimately validated, so clear the per-level signal.
					chain.levelValidationFailed = !validated
					return validated
				}
				chain.levelValidationFailed = false
				return true
			}
			// The parent promised a signed zone (childDS present) but the
			// response's DNSKEY set does not match it — a forged or stale key
			// set.  The level is bogus, not clean insecure: mark the per-level
			// signal so the MQTYPE warm gate refuses the bundled types (the
			// enforce gate refuses the primary answer either way).
			chain.levelValidationFailed = true
		}

		// Verify using self-signature against embedded root trust anchors:
		// the root DNSKEY RRset must be signed by a key matching a loaded
		// trust anchor (RFC 4035 §5.2), not merely contain one.
		if currentDomain == config.DNSRootZone {
			trustedRoot := crypto.MatchingRootKeys(dnskeyRecords)
			if len(trustedRoot) == 0 {
				if log.IsDebug() {
					log.Debugf("SECURITY: root DNSKEY set does not match embedded trust anchors")
				}
				chain.levelValidationFailed = true
				return false
			}
			if err := crypto.VerifyDNSKEYWithTrusted(dnskeyRecords, trustedRoot, dnskeyRRSIGs); err != nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: root DNSKEY trust-anchor verification failed: %v", err)
				}
				chain.levelValidationFailed = true
				return false
			}
			crypto.ObserveRootDNSKEY(dnskeyRecords, dnskeyRRSIGs, trustedRoot)
			chain.zoneDNSKEYs = dnskeyRecords
			crypto.CacheZoneKeys(currentDomain, dnskeyRecords, dnskeyRRSIGs)

			// Now verify the answer with the newly verified keys.  No
			// downgrade guard here by construction: the root has no parent
			// DS to advertise algorithm 18, so CheckMLDSADowngrade would
			// no-op — the root's own trust-anchor key match above is the
			// whole advertisement check.
			if len(response.Answer) > 0 {
				validated, adSuppressed, _, valErr := crypto.IsResponseValid(response, dnskeyRecords)
				if valErr != nil {
					if log.IsDebug() {
						log.Debugf("SECURITY: response validation failed for %s: %v", currentDomain, valErr)
					}
				}
				if validated && adSuppressed {
					chain.adSuppressed = true // RFC 5155 §9.2 — validated, AD-ineligible
				}
				// Same rollover recovery as the DS path above — a validated
				// level clears the earlier known-key failure.
				chain.levelValidationFailed = !validated
				return validated
			}
			chain.levelValidationFailed = false
			return true
		}
	}

	return false // no verifiable keys — clean insecure, not a failure
}

func (r *Recursive) isDNSSECValid(ctx context.Context, response *dns.Msg, nameservers []string, question Question, currentDomain string, ecs *edns.ECSOption, forceTCP bool, chain *dnssecChain) bool {
	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return false
	}
	if len(response.Answer) == 0 {
		return false
	}

	// If we already have verified DNSKEYs for this zone, verify directly
	if len(chain.zoneDNSKEYs) > 0 {
		return r.validateOrRetry(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, chain, chain.zoneDNSKEYs)
	}

	if len(chain.childDS) == 0 {
		// Unsigned delegation (no DS at the cut): the zone has no verifiable
		// keys, so a DNSKEY fetch can only return empty — skip it, it would
		// cost one query per unsigned answer level for nothing.  The result
		// is the same: unvalidated, and (matching the caller) no EDE for
		// clean insecure delegations.
		return false
	}

	// Delegate to ensureZoneDNSKEYs — it fetches, verifies (DS / root
	// trust-anchor cross-check / insecure-delegation), and caches the keys.
	r.ensureZoneDNSKEYs(ctx, nameservers, currentDomain, chain)
	if len(chain.zoneDNSKEYs) == 0 {
		// A clean insecure delegation (updateDNSSECChain verified an
		// authenticated no-DS denial — an unsigned zone) is NOT a validation
		// failure: no EDE, and the response stays cacheable.  Only a
		// delegation that claimed DS records (or whose no-DS could not be
		// proven) is genuinely unverifiable and gets EDE 6 (DNSBogus) —
		// mirroring updateDNSSECChain's posture: unverifiable → bogus,
		// proven no-DS → insecure.
		if (len(chain.childDS) > 0 || chain.dsPresentButUnverified) && chain.lastEDECode == 0 {
			chain.lastEDECode = dns.ExtendedErrorDNSBogus
			chain.lastSigner, chain.lastKeyTag = zdnsutil.Canonical(dnsutil.Fqdn(currentDomain)), 0
		}
		return false
	}

	return r.validateOrRetry(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, chain, chain.zoneDNSKEYs)
}

// validateOrRetry validates a response against verified DNSKEYs.  When RRSIGs
// are missing, it retries the authoritative query once — a different NS may
// have synchronised signatures.  Missing RRSIGs (not bogus) don't set DNSBogus
// and don't trigger dnssec_enforce.
// verifyResponseOnce runs crypto.IsResponseValid with the per-level memo:
// the level gate (isValidWithDNSSEC) and processAnswerWithDNSSEC share one
// verification per response+keys pair instead of paying the full signature
// pass twice on every signed delegation level.
func (r *Recursive) verifyResponseOnce(chain *dnssecChain, response *dns.Msg, currentDomain string, keys []*dns.DNSKEY) (valid, adSuppressed bool, err error) {
	if m := chain.verifyMemo; m.response == response && sameKeySlice(m.keys, keys) {
		return m.valid, m.adSuppressed, m.err
	}
	cryptoValid, cryptoADSuppressed, _, verifiedSigs, cryptoErr := r.resolver.validator.Crypto.IsResponseValidWithSigs(response, keys)
	valid, adSuppressed, err = cryptoValid, cryptoADSuppressed, cryptoErr
	// Draft §8.2 downgrade guard: a zone whose authenticated DS advertises
	// ML-DSA-44 must not be authenticated through a weaker algorithm alone
	// — an attacker strips the ML-DSA-44 signatures to force exactly this.
	if cryptoValid {
		if gerr := dnssec.CheckMLDSADowngrade(chain.childDS, verifiedSigs); gerr != nil {
			if log.IsDebug() {
				log.Debugf("SECURITY: ml-dsa downgrade guard rejected %s: %v", currentDomain, gerr)
			}
			valid, err = false, gerr
		}
	}
	// RFC 5155 §9.2 / RFC 4035 §3.2.3: adSuppressed leaves valid true — the
	// proof verified; only the AD bit is ineligible (the response builder's
	// gate owns that via QueryResult.DNSSECADSuppressed).  Folding it into
	// valid=false here misclassified every opt-out denial as a validation
	// failure (EDE 10, uncacheable) although the crypto succeeded.
	chain.verifyMemo = dnssecVerifyMemo{response: response, keys: keys, valid: valid, adSuppressed: adSuppressed, err: err}
	return valid, adSuppressed, err
}

// validateWithDowngradeGuard is IsResponseValidWithSigs with the draft §8.2
// downgrade guard consulted against the level's authenticated DS — the
// verification path every walk verdict sink without a memo shares (the
// DS-verified key recovery, the RRSIG retry, the NSEC denial verdict).
// verifyResponseOnce applies the same guard inside its memo.
func (r *Recursive) validateWithDowngradeGuard(response *dns.Msg, keys []*dns.DNSKEY, childDS []*dns.DS) (valid, adSuppressed bool, proof []dns.RR, verifiedSigs []*dns.RRSIG, err error) {
	valid, adSuppressed, proof, verifiedSigs, err = r.resolver.validator.Crypto.IsResponseValidWithSigs(response, keys)
	if valid {
		if gerr := dnssec.CheckMLDSADowngrade(childDS, verifiedSigs); gerr != nil {
			if log.IsDebug() {
				log.Debugf("SECURITY: ml-dsa downgrade guard rejected: %v", gerr)
			}
			valid, err = false, gerr
		}
	}
	return valid, adSuppressed, proof, verifiedSigs, err
}

// sameKeySlice reports identity equality — the memo is only valid for the
// same underlying keys slice, never for equal-but-different sets.
func sameKeySlice(a, b []*dns.DNSKEY) bool {
	if len(a) == 0 || len(a) != len(b) {
		return len(a) == 0 && len(b) == 0
	}
	return &a[0] == &b[0]
}

func (r *Recursive) validateOrRetry(ctx context.Context, response *dns.Msg, nameservers []string, question Question, currentDomain string, ecs *edns.ECSOption, forceTCP bool, chain *dnssecChain, verifiedKeys []*dns.DNSKEY) bool {
	validated, adSuppressed, err := r.verifyResponseOnce(chain, response, currentDomain, verifiedKeys)
	// A previous delegation level may have left a non-zero lastEDECode
	// (e.g. DNSBogus when the TLD's DNSKEYs were unreachable).  If THIS
	// level validates cleanly, the stale EDE must not surface to the
	// client — clear it before the success return below.
	if err == nil && validated {
		chain.lastEDECode = 0
		chain.lastSigner, chain.lastKeyTag = "", 0
	}
	if err != nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: answer RRSIG verification failed for %s: %v", question.Name, err)
		}

		// RFC 6840 §3.1: record the failing (signer zone, key tag) alongside
		// the EDE — the bad-cache identity the failure is keyed by.
		chain.lastSigner, chain.lastKeyTag = dnssecFailureIdentity(response, question, currentDomain)

		if errors.Is(err, dnssec.ErrMissingRRSIG) {
			if r.tryRRSIGRetry(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, verifiedKeys, chain) {
				// The retry rewrote response's RR sections in place — the
				// memo verdict was computed over the pre-rewrite content and
				// must not outlive its subject (nothing re-verifies this
				// response at this level today; this pins the invariant).
				chain.verifyMemo = dnssecVerifyMemo{}
				return true
			}
			chain.lastEDECode = dns.ExtendedErrorRRSIGsMissing
			return false
		}

		chain.lastEDECode = dnssec.ErrorToEDE(err)
		if r.isZoneCut(response, currentDomain) {
			if log.IsDebug() {
				log.Debugf("SECURITY: zone cut detected for %s — RRSIG signer differs from %s", question.Name, currentDomain)
			}
			chain.zoneCutDetected = true
		}
		return false
	}
	if !validated {
		chain.lastEDECode = dns.ExtendedErrorRRSIGsMissing
		chain.lastSigner, chain.lastKeyTag = dnssecFailureIdentity(response, question, currentDomain)
		return false
	}
	// RFC 5155 §9.2: an AD-suppressed level validated — the sticky chain
	// mark keeps the client-facing AD bit off (the response builder's gate).
	if adSuppressed {
		chain.adSuppressed = true
	}
	return true
}

// tryRRSIGRetry re-queries the authoritative nameservers and validates the
// response against the given verified keys.  Returns true if the retry
// succeeds with valid RRSIGs.
func (r *Recursive) tryRRSIGRetry(ctx context.Context, response *dns.Msg, nameservers []string, question Question, currentDomain string, ecs *edns.ECSOption, forceTCP bool, verifiedKeys []*dns.DNSKEY, chain *dnssecChain) bool {
	retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultDNSQueryTimeout)
	defer retryCancel()
	retryResp, _, retryErr := r.queryNameserversConcurrent(retryCtx, nameservers, question, ecs, forceTCP, currentDomain, r.resolver.validator.Poisonguard, false)
	if retryErr != nil || retryResp == nil {
		if log.IsDebug() {
			if retryErr != nil {
				log.Debugf("SECURITY: RRSIG retry failed for %s: %v", question.Name, retryErr)
			} else {
				log.Debugf("SECURITY: RRSIG retry failed for %s (no response)", question.Name)
			}
		}
		return false
	}
	defer pool.DefaultMessage.Put(retryResp)

	// The retry verdict consults the draft §8.2 guard with the same
	// authenticated DS the first pass held — a stripped alg-18 set that
	// re-answers classical-only through the retry is the same downgrade.
	retryValidated, retryADSuppressed, _, _, retryValErr := r.validateWithDowngradeGuard(retryResp, verifiedKeys, chain.childDS)
	if retryValErr != nil || !retryValidated {
		if log.IsDebug() {
			if retryValErr != nil {
				log.Debugf("SECURITY: RRSIG retry failed for %s: %v", question.Name, retryValErr)
			} else {
				log.Debugf("SECURITY: RRSIG retry failed for %s (not validated)", question.Name)
			}
		}
		return false
	}

	if retryADSuppressed {
		chain.adSuppressed = true // RFC 5155 §9.2 — validated, AD-ineligible
	}
	if log.IsDebug() {
		log.Debugf("SECURITY: RRSIG retry succeeded for %s", question.Name)
	}
	response.Answer = append([]dns.RR(nil), retryResp.Answer...)
	response.Ns = append([]dns.RR(nil), retryResp.Ns...)
	response.Extra = append([]dns.RR(nil), retryResp.Extra...)
	return true
}

// recordDNSSECFailure builds the enforce-mode failure for a bogus validated
// answer.  cd is the RFC 4035 §5.5 Checking-Disabled bit of the original
// query: "MUST return the full response if and only if the original query had
// the CD bit set" — a CD=1 query gets the served result (no AD, DNSSECEDE
// keeps it uncached) instead of the error/SERVFAIL.
func (r *Recursive) recordDNSSECFailure(chain *dnssecChain, validated, cd bool, msg string) error {
	if len(chain.childDS) == 0 || validated {
		return nil
	}
	if !r.dnssecEnforce || cd {
		return nil
	}
	return &DNSSECError{EDECode: chain.lastEDECode, Message: msg}
}

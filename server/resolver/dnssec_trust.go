// DNSSEC chain-of-trust construction: DNSKEY retrieval per zone, DS
// verification at delegations, insecure-zone denial (no-DS in parent), and
// the offline trust-anchor / CDS / CDNSKEY recovery paths.

package resolver

import (
	"context"
	"fmt"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pending"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// verifyDNSKEYWithDS authenticates a child zone's DNSKEY RRset against the
// parent's DS records: at least one key must match a DS digest (RFC 4035
// §5.2 step 1), AND that matched key must sign the entire RRset (step 2).
// Verifying with the matched key specifically — not any key in the set —
// is what binds the RRset to the DS: an on-path attacker who appends their
// own key can self-sign the modified set, but cannot forge the matched key's
// signature.  Returns the matched key on success; the VerifyDelegationDS
// error (ErrNoDS / ErrDSMismatch / ErrUnsupportedDigest / ErrNoZoneKeyBit)
// is preserved for EDE classification, and errDNSKEYSelfSign is returned
// when no RRSIG from the matched key covers the RRset.
func verifyDNSKEYWithDS(crypto *dnssec.CryptoValidator, childDS []*dns.DS, dnskeyRecords []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) (*dns.DNSKEY, error) {
	matchedKeys, err := crypto.VerifyDelegationDSAll(childDS, dnskeyRecords)
	if err != nil || len(matchedKeys) == 0 {
		return nil, err
	}
	if err := crypto.VerifyDNSKEYWithTrusted(dnskeyRecords, matchedKeys, dnskeyRRSIGs); err != nil {
		return nil, fmt.Errorf("%w: key_tag=%d", errDNSKEYSelfSign, matchedKeys[0].KeyTag())
	}
	return matchedKeys[0], nil
}

func (r *Recursive) updateDNSSECChain(ctx context.Context, response *dns.Msg, currentDomain, childZone string, nameservers []string, chain *dnssecChain) {
	crypto := r.resolver.validator.Crypto
	if crypto != nil && crypto.TrustPointDeleted() {
		// RFC 5011 §5 deleted trust point: no delegation can be proven
		// signed or unsigned against a deleted anchor set — clear the
		// marks so the walk serves the zone insecure instead of bogus.
		chain.childDS = nil
		chain.dsPresentButUnverified = false
		return
	}

	// Extract DS records from the Authority section. The DS RRset MUST be
	// cryptographically signed by the parent zone's DNSKEY. Without this
	// verification, an on-path attacker can inject forged DS records and
	// completely bypass the DNSSEC chain of trust.
	// Look for DS records in both Authority and Answer sections.
	// When the same server hosts both parent and child zones, DS
	// records may appear in the Answer section instead of Authority.
	dsRecords := dnssec.FindDS(response.Ns)
	dsRecords = append(dsRecords, dnssec.FindDS(response.Answer)...)
	switch {
	case len(dsRecords) > 0:
		// Ensure we have verified DNSKEYs for the current (parent) zone.
		// Delegation responses don't carry DNSKEY records — query explicitly.
		r.ensureZoneDNSKEYs(ctx, nameservers, currentDomain, chain)
		verifiedDS := r.verifyDelegationDSRRSIG(response, childZone, chain, dsRecords)
		chain.childDS = verifiedDS
		chain.dsPresentButUnverified = false
		if len(verifiedDS) > 0 {
			if log.IsDebug() {
				log.Debugf("SECURITY: verified %d DS record(s) for delegation to %s", len(verifiedDS), childZone)
			}
		} else {
			chain.dsPresentButUnverified = true
			if log.IsDebug() {
				log.Debugf("SECURITY: DS verification failed for %s (RRSIG check failed)", childZone)
			}
		}
	default:
		// No DS records in the delegation response. A missing DS must be
		// proven by an authenticated NSEC/NSEC3 denial when the parent zone
		// is signed — otherwise an on-path attacker could strip the DS
		// RRset and downgrade a signed delegation to insecure (RFC 4035
		// §5.2). Unverifiable delegations are treated as bogus, never as
		// insecure. When the parent has no verifiable DNSKEYs (a genuinely
		// unsigned parent), the delegation is insecure.
		if !r.dnssecEnforce {
			// Enforcement off: the no-DS denial only gates bogus
			// classification, which enforcement never reaches — a missing
			// DS means insecure outright.  Skipping the DS + DNSKEY
			// verification saves 1-2 RTT per unsigned delegation level
			// (most CN domains — qq.com, baidu.com, tencent-cloud.net —
			// are unsigned).  Signed domains (DS present) keep the full
			// chain build above.
			chain.childDS = nil
			chain.dsPresentButUnverified = false
			if log.IsDebug() {
				log.Debugf("SECURITY: no DS for %s — insecure delegation (no-DS verification skipped, enforce off)", childZone)
			}
			break
		}
		noDS, dsRaced := r.verifyNoDSInParent(ctx, nameservers, childZone, currentDomain, chain)
		switch {
		case noDS:
			chain.childDS = nil
			chain.dsPresentButUnverified = false
			if log.IsDebug() {
				log.Debugf("SECURITY: authenticated no-DS denial for %s (insecure delegation)", childZone)
			}
		case dsRaced:
			// The DS query raced the delegation: verifyNoDSInParent verified
			// the DS inline and recorded the outcome in the chain — a
			// verified DS is set in chain.childDS, a failed verification
			// left dsPresentButUnverified set, so the delegation stays
			// unverifiable, never downgraded to insecure.
			if chain.dsPresentButUnverified {
				if log.IsDebug() {
					log.Debugf("SECURITY: raced DS verification failed for %s — delegation unverifiable", childZone)
				}
			}
		case len(chain.zoneDNSKEYs) == 0:
			chain.childDS = nil
			chain.dsPresentButUnverified = false
			if log.IsDebug() {
				log.Debugf("SECURITY: parent zone without DNSKEYs — insecure delegation for %s", childZone)
			}
		default:
			chain.childDS = nil
			chain.dsPresentButUnverified = true
			if log.IsDebug() {
				log.Debugf("SECURITY: no authenticated denial for missing DS at %s — delegation unverifiable", childZone)
			}
		}
	}

	// Check for cached DNSKEYs for the child zone
	cachedKeys := crypto.ZoneKeys(childZone)
	if len(cachedKeys) > 0 {
		chain.zoneDNSKEYs = cachedKeys
	} else {
		chain.zoneDNSKEYs = nil
	}
}

// verifyNoDSInParent confirms that a signed parent zone has no DS record at
// the delegation point by requiring an authenticated NSEC/NSEC3 denial from
// the parent's authoritative servers.  Returns (denialValid, dsRaced):
// denialValid is false when the denial cannot be proven (the delegation must
// then be treated as unverifiable, not insecure); dsRaced is true when the DS
// query found DS records — the delegation response simply raced the
// delegation, so the DS was verified inline against the parent's keys and
// chain.childDS / chain.dsPresentButUnverified were set accordingly.
func (r *Recursive) verifyNoDSInParent(ctx context.Context, nameservers []string, childZone, currentDomain string, chain *dnssecChain) (denialValid, dsRaced bool) {
	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return false, false
	}
	if len(chain.zoneDNSKEYs) == 0 {
		// The denial can only be verified against the parent zone's keys,
		// and the DS-present branch that normally loads them did not fire.
		r.ensureZoneDNSKEYs(ctx, nameservers, currentDomain, chain)
	}
	if len(chain.zoneDNSKEYs) == 0 {
		// Parent has no verifiable DNSKEYs — cannot authenticate a denial.
		return false, false
	}

	dsQuestion := Question{Name: dnsutil.Fqdn(childZone), Qtype: dns.TypeDS, Qclass: dns.ClassINET}
	resp, _, err := r.queryNameserversConcurrent(ctx, nameservers, dsQuestion, nil, chain.forceTCP, currentDomain, r.resolver.validator.Poisonguard, false) // _ = verdict: poison already gated per-response in queryNameserversConcurrent
	if err != nil || resp == nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: DS query for %s failed: %v", childZone, err)
		}
		return false, false
	}
	defer pool.DefaultMessage.Put(resp)

	// A DS answer means the delegation response raced the delegation — e.g.
	// a same-server parent+child shortcut answered the referral without DS.
	// The caller has no response to verify, so verify it here against the
	// parent's keys and record it in the chain.
	dsRecords := dnssec.FindDS(resp.Answer)
	dsRecords = append(dsRecords, dnssec.FindDS(resp.Ns)...)
	if len(dsRecords) > 0 {
		if verified := r.verifyDelegationDSRRSIG(resp, childZone, chain, dsRecords); len(verified) > 0 {
			chain.childDS = verified
			chain.dsPresentButUnverified = false
			if log.IsDebug() {
				log.Debugf("SECURITY: verified %d DS record(s) for delegation to %s (raced)", len(verified), childZone)
			}
		} else {
			chain.childDS = nil
			chain.dsPresentButUnverified = true
			if log.IsDebug() {
				log.Debugf("SECURITY: raced DS verification failed for %s — delegation unverifiable", childZone)
			}
		}
		return false, true
	}

	validated, _, _, valErr := crypto.IsResponseValid(resp, chain.zoneDNSKEYs) // trust decision: AD suppression is irrelevant here
	if valErr != nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: no-DS denial verification failed for %s: %v", childZone, valErr)
		}
	}
	// RFC 4035 §5.2: the denial must also show the delegation point itself
	// exists — an NSEC/NSEC3 at the child name with the NS bit (or Opt-Out
	// coverage). Without it, a validly-signed NODATA for an ordinary name
	// would wrongly mark the delegation insecure.
	if validated && !dnssec.ProvesNoDSAtDelegation(resp, childZone) {
		if log.IsDebug() {
			log.Debugf("SECURITY: no-DS denial for %s lacks the delegation NS bit — not an insecure-delegation proof", childZone)
		}
		return false, false
	}
	return validated, false
}

func (r *Recursive) ensureZoneDNSKEYs(ctx context.Context, nameservers []string, zone string, chain *dnssecChain) {
	if len(chain.zoneDNSKEYs) > 0 {
		return // Already have verified DNSKEYs for this zone
	}

	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return
	}
	if crypto.TrustPointDeleted() {
		return // RFC 5011 §5: no anchor to verify against — skip the DNSKEY RTT
	}

	// Check cache first
	if cached := crypto.ZoneKeys(zone); len(cached) > 0 {
		chain.zoneDNSKEYs = cached
		return
	}

	if len(nameservers) == 0 {
		if log.IsDebug() {
			log.Debugf("SECURITY: no nameservers available to query DNSKEY for %s", zone)
		}
		return
	}

	// Singleflight per zone: without a flight, N cold walks each fire
	// N×len(nameservers) DNSKEY queries.  One leader fetches+verifies+caches.
	r.dnskeyFlightOnce.Do(func() {
		r.dnskeyFlight = pending.NewResultGroup[string, []*dns.DNSKEY]()
	})
	// _ = error/leader: a follower whose ctx expired gets the zero value;
	// the len(keys) check below treats it as a miss.
	keys, _, _ := r.dnskeyFlight.Do(ctx, zdnsutil.Canonical(dnsutil.Fqdn(zone)), func(ctx context.Context) ([]*dns.DNSKEY, error) {
		// A concurrent walk may have populated the zone-key cache while we
		// waited for leadership — re-check before fetching.
		if cached := crypto.ZoneKeys(zone); len(cached) > 0 {
			return cached, nil
		}
		r.fetchZoneDNSKEYs(ctx, nameservers, zone, chain)
		return chain.zoneDNSKEYs, nil
	})
	if len(keys) > 0 {
		chain.zoneDNSKEYs = keys
	}
}

// fetchZoneDNSKEYs queries the zone's authoritative nameservers for DNSKEY
// records, verifies them (DS match, offline KSK, root trust anchors) and
// caches the verified keys.
func (r *Recursive) fetchZoneDNSKEYs(ctx context.Context, nameservers []string, zone string, chain *dnssecChain) {
	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return
	}

	// Query the zone's authoritative nameservers for DNSKEY records
	dnskeyQuestion := Question{Name: dnsutil.Fqdn(zone), Qtype: dns.TypeDNSKEY, Qclass: dns.ClassINET}
	dnskeyResp, _, err := r.queryNameserversConcurrent(ctx, nameservers, dnskeyQuestion, nil, chain.forceTCP, zone, r.resolver.validator.Poisonguard, false) // _ = verdict: poison already gated per-response in queryNameserversConcurrent
	if err != nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: DNSKEY query failed for %s: %v", zone, err)
		}
		return
	}
	defer pool.DefaultMessage.Put(dnskeyResp)

	dnskeyRecords := dnssec.FindDNSKEYs(dnskeyResp.Answer)
	if len(dnskeyRecords) == 0 {
		if log.IsDebug() {
			log.Debugf("SECURITY: no DNSKEY records found for %s", zone)
		}
		return
	}

	allSigs := dnssec.CollectRRSIGs(dnskeyResp.Answer, dnskeyResp.Ns, dnskeyResp.Extra)
	dnskeyRRSIGs := dnssec.FindRRSIGs(allSigs, dnsutil.Fqdn(zone), dns.TypeDNSKEY)

	// Verify using parent DS if available (secure delegation).  The DS
	// match AND the matched key's signature over the whole RRset must
	// both hold (RFC 4035 §5.2) — see verifyDNSKEYWithDS.
	if len(chain.childDS) > 0 {
		if matchedKey, err := verifyDNSKEYWithDS(crypto, chain.childDS, dnskeyRecords, dnskeyRRSIGs); err == nil && matchedKey != nil {
			chain.zoneDNSKEYs = dnskeyRecords
			crypto.CacheZoneKeys(zone, dnskeyRecords, dnskeyRRSIGs)
			if log.IsDebug() {
				log.Debugf("SECURITY: verified zone DNSKEY for %s via DS match (key_tag=%d)", zone, matchedKey.KeyTag())
			}
			return
		}
		// DS→DNSKEY mismatch may indicate an offline KSK (RFC 7344): the KSK
		// is referenced by the parent DS but not published in the DNSKEY set.
		// CDS/CDNSKEY records in the child zone carry the intended DS/key,
		// signed by the offline KSK. The digest match against the parent DS
		// (full SHA-256) is cryptographically equivalent to DS validation —
		// an attacker who can forge a matching digest already owns the keys.
		// The DNSKEY set is then bound to the matched digest: a key in the
		// set must produce the same digest (the CDS/CDNSKEY and the DNSKEY
		// are separate responses — the match authenticates the KSK, the
		// binding prevents an injected rogue key from riding along).
		//
		// DESIGN NOTE: verifyOfflineKSK (→ verifyViaCDS / verifyViaCDNSKEY)
		// is intentionally kept as a defense-in-depth measure for true offline
		// KSK deployments.  This is NOT dead code — do not remove.
		if matchedDS := r.verifyOfflineKSK(ctx, nameservers, zone, chain); matchedDS != nil {
			matchedKey, err := crypto.VerifyDelegationDS([]*dns.DS{matchedDS}, dnskeyRecords)
			if err != nil || matchedKey == nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: offline KSK matched for %s but DNSKEY set lacks the key: %v", zone, err)
				}
				return
			}
			// Bind the WHOLE accepted set: the DNSKEY RRset signature made
			// by the matched KSK covers every member — a rogue key injected
			// into the DNSKEY response breaks the set signature and is
			// rejected here (RFC 4035 §5.2), instead of riding along.
			if !dnskeySetSignedBy(crypto, matchedKey, dnskeyRecords, dnskeyRRSIGs) {
				if log.IsDebug() {
					log.Debugf("SECURITY: offline KSK matched for %s but the DNSKEY RRset is not signed by it — set not trusted", zone)
				}
				return
			}
			chain.zoneDNSKEYs = dnskeyRecords
			crypto.CacheZoneKeys(zone, dnskeyRecords, dnskeyRRSIGs)
			if log.IsDebug() {
				log.Debugf("SECURITY: verified zone DNSKEY for %s via offline KSK (CDS/CDNSKEY match)", zone)
			}
			return
		}
		if log.IsDebug() {
			log.Debugf("SECURITY: DS→DNSKEY mismatch for %s", zone)
		}
		return
	}

	// For root zone, verify that a key matching an embedded trust anchor
	// signs the full root DNSKEY RRset (RFC 4035 §5.2).
	if zone == config.DNSRootZone {
		trustedRoot := crypto.MatchingRootKeys(dnskeyRecords)
		if len(trustedRoot) == 0 {
			if log.IsDebug() {
				log.Debugf("SECURITY: root DNSKEY set does not match embedded trust anchors")
			}
			return
		}
		if err := crypto.VerifyDNSKEYWithTrusted(dnskeyRecords, trustedRoot, dnskeyRRSIGs); err != nil {
			if log.IsDebug() {
				log.Debugf("SECURITY: root DNSKEY trust-anchor verification failed: %v", err)
			}
			return
		}
		crypto.ObserveRootDNSKEY(dnskeyRecords, dnskeyRRSIGs, trustedRoot)
		chain.zoneDNSKEYs = dnskeyRecords
		crypto.CacheZoneKeys(zone, dnskeyRecords, dnskeyRRSIGs)
		if log.IsDebug() {
			log.Debugf("SECURITY: verified root DNSKEY against trust anchors")
		}
		return
	}

	// Non-root zone without DS in parent — insecure delegation.
	if log.IsDebug() {
		log.Debugf("SECURITY: insecure delegation for %s — DNSKEYs not trusted (no DS in parent)", zone)
	}
}

// verifyDelegationDSRRSIG cryptographically verifies the RRSIGs over DS records
// at a delegation point.
func (r *Recursive) verifyDelegationDSRRSIG(response *dns.Msg, childZone string, chain *dnssecChain, dsRecords []*dns.DS) []*dns.DS {
	crypto := r.resolver.validator.Crypto
	if crypto == nil {
		return nil
	}
	parentKeys := chain.zoneDNSKEYs
	if len(parentKeys) == 0 {
		// Never fall back to a previous delegation level's keys: verifying a
		// child DS against stale parent keys always fails and marks valid
		// delegations bogus. Fail closed when the parent's keys are unknown.
		if log.IsDebug() {
			log.Debugf("SECURITY: no parent DNSKEYs to verify DS RRSIG for %s", childZone)
		}
		return nil
	}

	allSigs := dnssec.CollectRRSIGs(response.Ns, response.Extra, response.Answer)
	dsRRSIGs := dnssec.FindRRSIGs(allSigs, dnsutil.Fqdn(childZone), dns.TypeDS)
	if len(dsRRSIGs) == 0 {
		if log.IsDebug() {
			log.Debugf("SECURITY: no RRSIG found for DS records of %s", childZone)
		}
		return nil
	}

	// Allocate RR slice for DS verification. This is a cold path
	// (only on delegation changes); pooling is not warranted.
	rrset := make([]dns.RR, len(dsRecords))
	for i, ds := range dsRecords {
		rrset[i] = ds
	}

	// Key tags are memoised once per validation — miekg's KeyTag() computes
	// the RFC 4034 App. B digest on every call (same rationale as the
	// keyTagIdx map in crypto.go's RRset loop).
	parentKeyTags := dnssec.KeyTags(parentKeys)
	for _, rrsig := range dsRRSIGs {
		for i, key := range parentKeys {
			if parentKeyTags[i] != rrsig.KeyTag {
				continue
			}
			if err := crypto.VerifyRRset(rrset, rrsig, key); err == nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: DS RRSIG verified for %s (key_tag=%d)", childZone, key.KeyTag())
				}
				return dsRecords
			}
		}
	}

	if log.IsDebug() {
		log.Debugf("SECURITY: DS RRSIG verification failed for %s", childZone)
	}
	return nil
}

// verifyOfflineKSK confirms an offline-KSK delegation (RFC 7344) via CDS or
// CDNSKEY: either record set matching the parent DS validates the delegation.
// CDS is tried first; CDNSKEY is the fallback (RFC 7344 §6).  Returns the
// matched digest record (as a DS) so the caller can bind the child zone's
// DNSKEY RRset to it — the CDS/CDNSKEY match alone authenticates the offline
// KSK; the DNSKEY set returned in a separate response must still be proven
// to contain that key.
//
// The match requires the FULL digest (not just key tag) to equal the parent DS
// — an attacker who can forge a SHA-256 preimage already owns the child zone's
// keys, so this is cryptographically equivalent to standard DS validation.
// dnskeySetSignedBy reports whether any RRSIG over the DNSKEY RRset
// verifies with the matched key — binding the entire set.
func dnskeySetSignedBy(crypto *dnssec.CryptoValidator, key *dns.DNSKEY, keys []*dns.DNSKEY, sigs []*dns.RRSIG) bool {
	if crypto == nil || key == nil || len(sigs) == 0 {
		return false
	}
	rrset := make([]dns.RR, len(keys))
	for i, k := range keys {
		rrset[i] = k
	}
	for _, sig := range sigs {
		if sig.KeyTag == key.KeyTag() {
			if err := crypto.VerifyRRset(rrset, sig, key); err == nil {
				return true
			}
		}
	}
	return false
}

func (r *Recursive) verifyOfflineKSK(ctx context.Context, nameservers []string, zone string, chain *dnssecChain) *dns.DS {
	if ds := r.verifyViaCDS(ctx, nameservers, zone, chain); ds != nil {
		return ds
	}
	return r.verifyViaCDNSKEY(ctx, nameservers, zone, chain)
}

// verifyViaCDS confirms a secure delegation by querying the child zone's CDS
// records and checking that they match the parent DS (RFC 7344 §3.1).
func (r *Recursive) verifyViaCDS(ctx context.Context, nameservers []string, zone string, chain *dnssecChain) *dns.DS {
	cdsQ := Question{Name: dnsutil.Fqdn(zone), Qtype: dns.TypeCDS, Qclass: dns.ClassINET}
	cdsResp, _, err := r.queryNameserversConcurrent(ctx, nameservers, cdsQ, nil, chain.forceTCP, zone, r.resolver.validator.Poisonguard, false) // _ = verdict: poison already gated per-response in queryNameserversConcurrent
	if err != nil || cdsResp == nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: CDS query failed for %s: %v", zone, err)
		}
		return nil
	}
	defer pool.DefaultMessage.Put(cdsResp)

	cdsRecords := dnssec.FindCDS(cdsResp.Answer)
	for _, ds := range chain.childDS {
		for _, cds := range cdsRecords {
			if cds.KeyTag == ds.KeyTag &&
				cds.Algorithm == ds.Algorithm &&
				cds.DigestType == ds.DigestType &&
				cds.Digest == ds.Digest {
				if log.IsDebug() {
					log.Debugf("SECURITY: CDS matches DS for %s (key_tag=%d)", zone, ds.KeyTag)
				}
				// CDS shares the DS wire format (RFC 7344 §3.1) — the
				// embedded dns.DS is the binding record for the DNSKEY set.
				return &cds.DS
			}
		}
	}
	return nil
}

// verifyViaCDNSKEY confirms a secure delegation by querying the child zone's
// CDNSKEY records and computing their DS digests against the parent DS
// (RFC 7344 §3.2). The CDNSKEY RRSIG cannot be verified in the offline-KSK
// case (signed by the unpublished KSK), so the digest match against the parent
// DS is the effective authentication.
func (r *Recursive) verifyViaCDNSKEY(ctx context.Context, nameservers []string, zone string, chain *dnssecChain) *dns.DS {
	cdnskeyQ := Question{Name: dnsutil.Fqdn(zone), Qtype: dns.TypeCDNSKEY, Qclass: dns.ClassINET}
	cdnskeyResp, _, err := r.queryNameserversConcurrent(ctx, nameservers, cdnskeyQ, nil, chain.forceTCP, zone, r.resolver.validator.Poisonguard, false) // _ = verdict: poison already gated per-response in queryNameserversConcurrent
	if err != nil || cdnskeyResp == nil {
		if log.IsDebug() {
			log.Debugf("SECURITY: CDNSKEY query failed for %s: %v", zone, err)
		}
		return nil
	}
	defer pool.DefaultMessage.Put(cdnskeyResp)

	cdnskeyRecords := dnssec.FindCDNSKEY(cdnskeyResp.Answer)
	for _, ds := range chain.childDS {
		for _, cdnskey := range cdnskeyRecords {
			computed := dnssec.ComputeDS(&cdnskey.DNSKEY, ds.DigestType)
			if computed == nil {
				continue
			}
			if computed.KeyTag == ds.KeyTag &&
				computed.Algorithm == ds.Algorithm &&
				computed.Digest == ds.Digest {
				if log.IsDebug() {
					log.Debugf("SECURITY: CDNSKEY→DS matches for %s (key_tag=%d)", zone, computed.KeyTag)
				}
				return computed
			}
		}
	}
	return nil
}

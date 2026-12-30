package resolver

import (
	"context"
	"fmt"
	"strings"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// collectBestNSMatch collects NS records from a DNS response's Authority and
// Answer sections and finds the best zone cut match for the query name.
// When no match is found, it either triggers a QNAME minimisation retry
// (continue=true) or returns a terminal result.
func (r *Recursive) collectBestNSMatch(response *dns.Msg, currentDomain, normalizedQname, queryName, qname string, qnameMinimise, validated, poisonSeen bool, ecsResponse *edns.ECSOption, chain *dnssecChain) (bestMatch string, bestNSRecords []*dns.NS, shouldContinue bool, termRes *QueryResult) {
	// Two direct passes over Ns/Answer — a merged slice was an allocation on
	// every referral level of every walk.
	for _, section := range [2][]dns.RR{response.Ns, response.Answer} {
		for _, rrec := range section {
			if ns, ok := rrec.(*dns.NS); ok {
				nsName := zdnsutil.Canonical(rrec.Header().Name)
				// A referral must delegate at-or-below the zone we asked:
				// an NS RRset whose owner is an ANCESTOR of currentDomain
				// is not a delegation for this walk (observed in the wild:
				// an authoritative answers a non-existent name with the
				// root NS set in the authority section — treating "." as a
				// referral aborts the walk as a non-closer referral).
				isMatch := dnsutil.IsBelow(dnsutil.Fqdn(nsName), dnsutil.Fqdn(normalizedQname)) &&
					dnsutil.IsBelow(dnsutil.Fqdn(currentDomain), dnsutil.Fqdn(nsName))
				if isMatch && len(nsName) >= len(bestMatch) {
					if len(nsName) > len(bestMatch) {
						bestMatch = nsName
						bestNSRecords = []*dns.NS{ns}
					} else {
						bestNSRecords = append(bestNSRecords, ns)
					}
				}
			}
		}
	}

	if len(bestNSRecords) == 0 {
		if qnameMinimise && !strings.EqualFold(queryName, qname) {
			pool.DefaultMessage.Put(response)
			return "", nil, true, nil
		}
		// Deep-copy before Put — pooled message backing array is reused.
		nsSlice := make([]dns.RR, len(response.Ns))
		copy(nsSlice, response.Ns)
		extraSlice := make([]dns.RR, len(response.Extra))
		copy(extraSlice, response.Extra)
		rcode := response.Rcode
		pool.DefaultMessage.Put(response)
		return "", nil, false, &QueryResult{
			Cacheable: true,
			Answer:    nil, Authority: nsSlice, Additional: extraSlice,
			Rcode: rcode, Validated: validated, CryptoValidated: validated, ECS: ecsResponse,
			Server: config.ProtoRecursive, Poisoned: poisonSeen, Err: nil,
			DNSSECADSuppressed: chain.adSuppressed,
		}
	}
	return bestMatch, bestNSRecords, false, nil
}

// applyQnameMinimisation applies RFC 9156 QNAME minimisation to the query
// question. Returns the (possibly minimised) question and the updated step count.
func (r *Recursive) applyQnameMinimisation(question Question, qname, currentDomain string, qnameMinimise bool, minimiseSteps int) (q Question, steps int) {
	if !qnameMinimise {
		return question, minimiseSteps
	}
	addLabels := labelsToAdd(qname, currentDomain, minimiseSteps,
		config.DefaultQnameMinimiseCount, config.DefaultMinimiseOneLabel)
	minQname := minimiseQNAME(qname, currentDomain, addLabels)
	if !strings.EqualFold(minQname, qname) {
		qtype := minimisationQtype(question.Qtype)
		if log.IsDebug() {
			log.Debugf("RECURSION: qname minimisation (RFC 9156) step=%d zone=%s, querying minimised name=%s type=%s",
				minimiseSteps, currentDomain, minQname, dns.TypeToString[qtype])
		}
		return Question{Name: minQname, Qtype: qtype, Qclass: question.Qclass}, minimiseSteps + 1
	}
	return question, minimiseSteps
}

// isApexSOANODATA reports whether the response is an authoritative NODATA
// whose SOA owner is the queried name.  A parent server that also hosts the
// child zone on the same platform answers a minimised query for a delegated
// name from its child-zone copy (aa + SOA at the qname) instead of referring;
// the SOA proves the qname is a zone apex, i.e. a zone cut.
func isApexSOANODATA(response *dns.Msg, queryName string) bool {
	if response == nil || !response.Authoritative || len(response.Answer) > 0 {
		return false
	}
	for _, rr := range response.Ns {
		if soa, ok := rr.(*dns.SOA); ok && dns.EqualName(dnsutil.Fqdn(soa.Header().Name), dnsutil.Fqdn(queryName)) {
			return true
		}
	}
	return false
}

// advanceApexZoneCut advances the walk through a zone cut revealed by an
// authoritative NODATA at the minimised qname (see isApexSOANODATA).  The
// qname's NS RRset is fetched from the same servers and the delegation is
// processed through the DNSSEC chain like any other zone cut.  Returns the
// next-level nameservers and zone, or ok=false when the cut cannot be
// established and the caller should keep exposing labels.
func (r *Recursive) advanceApexZoneCut(ctx context.Context, queryName string, nameservers []string, currentDomain string, ecs *edns.ECSOption, chain *dnssecChain, depth int, forceTCP bool, qname string) (nextNS []string, nextZone string, ok bool) {
	nsQuestion := Question{Name: dnsutil.Fqdn(queryName), Qtype: dns.TypeNS, Qclass: dns.ClassINET}
	nsResp, nsVerdict, err := r.queryNameserversConcurrent(ctx, nameservers, nsQuestion, ecs, forceTCP, currentDomain, r.resolver.validator.Poisonguard, false)
	if err != nil || nsResp == nil {
		if log.IsDebug() {
			log.Debugf("RECURSION: NS query for zone-cut candidate %s failed: %v", queryName, err)
		}
		return nil, "", false
	}
	defer pool.DefaultMessage.Put(nsResp)

	// The NS RRset may appear in the Answer section (same server hosts both
	// parent and child zones) or in a referral's Authority section.
	var nsRecords []*dns.NS
	for _, rrec := range append(nsResp.Ns, nsResp.Answer...) {
		if ns, isNS := rrec.(*dns.NS); isNS && dns.EqualName(dnsutil.Fqdn(rrec.Header().Name), dnsutil.Fqdn(queryName)) {
			nsRecords = append(nsRecords, ns)
		}
	}
	if len(nsRecords) == 0 {
		if log.IsDebug() {
			log.Debugf("RECURSION: no NS records for zone-cut candidate %s", queryName)
		}
		return nil, "", false
	}

	nsResult := r.resolveNextNameservers(ctx, nsRecords, nsResp, qname, currentDomain, depth, forceTCP)
	if len(nsResult.addrs) == 0 {
		// The cut cannot be established — return without touching the
		// chain, so the walk's parent-zone state stays intact for the next
		// iteration.
		if log.IsDebug() {
			log.Debugf("RECURSION: no reachable addresses for zone-cut candidate %s", queryName)
		}
		return nil, "", false
	}
	// Only mutate the chain once the cut is established: a partially
	// updated chain for a zone the walk never reaches could make the next
	// iteration validate parent responses against the candidate zone's
	// keys or treat a would-be-insecure delegation as unverifiable.
	r.updateDNSSECChain(ctx, nsResp, currentDomain, queryName, nameservers, chain)
	r.cacheGlueRecords(nsResult.glue)
	r.storeDelegation(zdnsutil.Canonical(queryName), currentDomain, nsRecords, nsResult.addrs, chain, nsVerdict)
	if log.IsDebug() {
		log.Debugf("RECURSION: zone=%s via authoritative-NODATA zone cut, %d NS names -> %d addresses (source=%s): %v",
			queryName, len(nsRecords), len(nsResult.addrs), nsResult.source, nsResult.addrs)
	}
	return nsResult.addrs, zdnsutil.Canonical(queryName), true
}

// checkLameDelegation detects lame delegations where NS records point back
// to the same zone but the response is not authoritative (AA flag not set).
// Returns a terminal result for the caller to return, or nil if not lame.
func (r *Recursive) checkLameDelegation(response *dns.Msg, currentDomain, bestMatch string, validated, poisonSeen bool, ecsResponse *edns.ECSOption, chain *dnssecChain) *QueryResult {
	currentDomainNormalized := zdnsutil.Canonical(currentDomain)
	if bestMatch != currentDomainNormalized || currentDomainNormalized == "." {
		return nil
	}
	if len(response.Answer) == 0 && !response.Authoritative {
		if log.IsDebug() {
			log.Debugf("RECURSION: lame delegation detected for %s — NS records point to same zone but response is not authoritative", currentDomain)
		}
		pool.DefaultMessage.Put(response)
		return &QueryResult{
			Cacheable: true,
			Server:    config.ProtoRecursive, ECS: ecsResponse, DNSSECADSuppressed: chain.adSuppressed,
			Poisoned:  poisonSeen,
			Err:       fmt.Errorf("lame delegation: no reachable authority for %s", currentDomain),
			DNSSECEDE: dns.ExtendedErrorNoReachableAuthority,
		}
	}
	// Deep-copy before Put: the pooled msg is returned to the pool for
	// reuse by another goroutine. RR objects are independently allocated
	// (Unpack does not alias the wire buffer), so the copied slices stay
	// valid — the copy documents that invariant and guards against future
	// pool/Unpack changes (internal/pool/pool.go Put semantics).
	nsSlice := make([]dns.RR, len(response.Ns))
	copy(nsSlice, response.Ns)
	extraSlice := make([]dns.RR, len(response.Extra))
	copy(extraSlice, response.Extra)
	rcode := response.Rcode
	pool.DefaultMessage.Put(response)
	// The rcode and the RFC 9824 §5.1 denial marks ride the terminal exactly
	// as they do at the collectBestNSMatch terminal (recursive.go attaches
	// CompactRestored/DenialProof there): an authoritative NXDOMAIN whose
	// authority carries the zone's own NS at the apex is a legal negative
	// answer shape — its rcode must reach the client, not be rewritten to
	// NOERROR.
	return &QueryResult{
		Cacheable: true,
		Authority: nsSlice, Additional: extraSlice,
		Rcode: rcode, Validated: validated, CryptoValidated: validated, ECS: ecsResponse,
		Server:             config.ProtoRecursive,
		Poisoned:           poisonSeen,
		DNSSECADSuppressed: chain.adSuppressed,
	}
}

// validateNODATAWithNSEC verifies NSEC/NSEC3 denial-of-existence records
// for NODATA/NXDOMAIN responses against the zone's verified DNSKEYs (RFC 4035).
// The RRSIG-verified proof records are returned alongside the verdict for
// RFC 8198 aggressive negative caching (nil unless cryptographically valid).
func (r *Recursive) validateNODATAWithNSEC(ctx context.Context, response *dns.Msg, nameservers []string, currentDomain string, chain *dnssecChain, validated bool) (bool, []dns.RR) {
	if len(response.Answer) > 0 {
		return validated, nil
	}
	if len(chain.zoneDNSKEYs) == 0 {
		if len(chain.childDS) == 0 && currentDomain != config.DNSRootZone {
			// Unsigned delegation (no DS at the cut, and not the always-signed
			// root): the zone has no verifiable keys, so there is nothing to
			// validate NSEC against — skip the DNSKEY prefetch, which would
			// cost one query per unsigned NODATA level for nothing.
			return validated, nil
		}
		r.ensureZoneDNSKEYs(ctx, nameservers, currentDomain, chain)
	}
	if len(chain.zoneDNSKEYs) > 0 {
		// The denial verdict consults the draft §8.2 guard through the shared
		// helper — a classical-only NSEC proof under an alg-18-advertising DS
		// is a stripped-signature downgrade, never an aggressive-cacheable proof.
		nsecValidated, nsecADSuppressed, proof, _, valErr := r.validateWithDowngradeGuard(response, chain.zoneDNSKEYs, chain.childDS)
		if valErr != nil {
			if log.IsDebug() {
				log.Debugf("SECURITY: NSEC validation failed for %s: %v", currentDomain, valErr)
			}
		}
		if nsecValidated {
			if nsecADSuppressed {
				// RFC 5155 §9.2: the proof verified, the AD bit is
				// ineligible.  The denial validates for ordinary caching;
				// the proof stays out of the RFC 8198 aggressive index —
				// the forward path drops opt-out proofs the same way (§5.2).
				chain.adSuppressed = true
				return true, nil
			}
			return true, proof
		}
	}
	return validated, nil
}

// restoreCompactNXNAME applies the RFC 9824 §5.1 rcode restoration: a
// cryptographically validated NODATA whose authority carries the NXNAME bit
// in an NSEC/NSEC3 type bitmap is rewritten to NXDOMAIN in place.  Reports
// whether the restoration happened so the terminal result carries
// CompactRestored and the cache honours the CO-bit contract downstream.
func (r *Recursive) restoreCompactNXNAME(response *dns.Msg, validated bool, currentDomain string) bool {
	if !validated || !dnssec.HasCompactNXNAME(response) {
		return false
	}
	if log.IsDebug() {
		log.Debugf("RECURSION: compact NODATA with NXNAME signal for %s — restoring NXDOMAIN", currentDomain)
	}
	response.Rcode = dns.RcodeNameError
	return true
}

// shouldRetryMinimisedQname checks RFC 9156 §2.3: if a minimised QNAME query
// returns answer records for a different owner name, expose the full QNAME
// and retry with the same nameservers.
func (r *Recursive) shouldRetryMinimisedQname(queryName, qname string, qnameMinimise bool, response *dns.Msg, normalizedQname string) bool {
	if !qnameMinimise || strings.EqualFold(queryName, qname) || len(response.Answer) == 0 {
		return false
	}
	for _, rr := range response.Answer {
		if rr != nil && strings.EqualFold(zdnsutil.Canonical(rr.Header().Name), normalizedQname) {
			return false
		}
	}
	return true
}

// processAnswerWithDNSSEC validates the answer section with DNSSEC, handles
// zone cut detection, and enforces bogus delegation policies. Returns a
// terminal result when the answer is ready, or nil to continue the
// delegation loop for NODATA/NXDOMAIN responses.
func (r *Recursive) processAnswerWithDNSSEC(ctx context.Context, response *dns.Msg, nameservers []string, question Question, currentDomain string, ecs *edns.ECSOption, forceTCP, poisonSeen bool, chain *dnssecChain, validated *bool, ecsResponse *edns.ECSOption, depth int) *QueryResult {
	if len(response.Answer) == 0 {
		return nil
	}

	*validated = r.isDNSSECValid(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, chain)

	if !*validated && chain.zoneCutDetected {
		chain.zoneCutDetected = false
		// The parent zone's DS records are for the parent→child
		// delegation; they do not apply to sub-zones discovered
		// via RRSIG signer mismatch. Clear them so failed zone
		// cut resolution is treated as insecure, not bogus.

		if cutValidated, cutErr := r.resolveZoneCut(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, chain, depth); cutErr == nil {
			*validated = cutValidated
			// RFC 4035 §5.5: with CD=1 the full response is served even on
			// a bogus zone-cut delegation — recordDNSSECFailure's CD gate
			// turns the enforce error off and the bogus-class DNSSECEDE
			// below keeps the result out of every cache.
			if err := r.recordDNSSECFailure(chain, *validated, question.CD,
				"bogus zone cut delegation for "+question.Name); err != nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: DNSSEC validation failed for %s — zone cut child has DS but RRSIG verification failed", question.Name)
				}
				pool.DefaultMessage.Put(response)
				return &QueryResult{Cacheable: true, Server: config.ProtoRecursive, ECS: ecsResponse, Err: err, DNSSECEDE: chain.lastEDECode, DNSSECSigner: chain.lastSigner, DNSSECKeyTag: chain.lastKeyTag, Poisoned: poisonSeen}
			}
		} else {
			if log.IsDebug() {
				log.Debugf("SECURITY: zone cut resolution failed for %s: %v (treating as insecure)", question.Name, cutErr)
			}
			*validated = false
		}
		answer := stripCrossZoneRecords(response.Answer, response.Extra, currentDomain)
		// No harvest here: a validated cut harvests inside resolveZoneCut,
		// scoped to the child zone the cut's keys actually verified — the
		// parent-scoped serving strip keeps sibling-zone records the child
		// keys never verified, and those must not feed the DNAME cache.
		auth := make([]dns.RR, len(response.Ns))
		copy(auth, response.Ns)
		extra := make([]dns.RR, len(response.Extra))
		copy(extra, response.Extra)
		pool.DefaultMessage.Put(response)
		return &QueryResult{
			Cacheable: true,
			Answer:    answer,
			Authority: auth, Additional: extra,
			Validated: *validated, CryptoValidated: *validated, DNSSECADSuppressed: chain.adSuppressed, ECS: ecsResponse, Server: config.ProtoRecursive,
			DNSSECEDE: chain.lastEDECode, DNSSECSigner: chain.lastSigner, DNSSECKeyTag: chain.lastKeyTag,
			Poisoned: poisonSeen,
		}
	}

	if (len(chain.childDS) > 0 || chain.dsPresentButUnverified) && !*validated {
		// The chain claims this zone is signed (a parent DS or an earlier
		// verified DNSKEY set exists) yet the answer did not validate.
		// RFC 4035 §5.2: every RRset in a signed zone MUST carry a
		// verifiable RRSIG — missing signatures on an alleged-signed zone
		// are a broken chain of trust, not an insecure delegation (an
		// insecure one is proven no-DS and never reaches this branch).
		// dnssec_enforce fails closed (RFC 4035 §5.5); with CD=1 the full
		// response is still served — no AD assertion (Validated stays
		// false), and the bogus-class DNSSECEDE keeps it out of every
		// cache (resolver.DNSSECCacheable).
		//
		// The RRSIGs-missing verdict is NOT exempted here: tryRRSIGRetry
		// has already re-asked a different NS, and a response that still
		// lacks signatures after that retry is precisely the injected /
		// stripped form an on-path interferer produces — serving it would
		// make dnssec_enforce ineffective exactly where interception
		// happens.
		if r.dnssecEnforce && !question.CD {
			pool.DefaultMessage.Put(response)
			return &QueryResult{
				Cacheable: true,
				Server:    config.ProtoRecursive, ECS: ecsResponse,
				Err:          fmt.Errorf("DNSSEC validation failed: bogus delegation for %s", question.Name),
				DNSSECEDE:    chain.lastEDECode,
				DNSSECSigner: chain.lastSigner, DNSSECKeyTag: chain.lastKeyTag,
				Poisoned: poisonSeen,
			}
		}
	}
	answer := stripCrossZoneRecords(response.Answer, response.Extra, currentDomain)
	r.harvestDNAMEs(answer, currentDomain, *validated)
	auth := make([]dns.RR, len(response.Ns))
	copy(auth, response.Ns)
	extra := make([]dns.RR, len(response.Extra))
	copy(extra, response.Extra)
	pool.DefaultMessage.Put(response)
	return &QueryResult{
		Cacheable: true,
		Answer:    answer,
		Authority: auth, Additional: extra,
		Validated: *validated, CryptoValidated: *validated, DNSSECADSuppressed: chain.adSuppressed, ECS: ecsResponse, Server: config.ProtoRecursive,
		DNSSECEDE: chain.lastEDECode, DNSSECSigner: chain.lastSigner, DNSSECKeyTag: chain.lastKeyTag,
		Poisoned: poisonSeen,
	}
}

// extractGlueIP extracts an IP address string from a glue record (A or AAAA)
// when the record name matches the given NS name. Returns ("", false) on mismatch.
func extractGlueIP(rr dns.RR, nsName string) (string, bool) {
	if !strings.EqualFold(rr.Header().Name, nsName) {
		return "", false
	}
	switch a := rr.(type) {
	case *dns.A:
		return a.A.String(), true
	case *dns.AAAA:
		return a.AAAA.String(), true
	default:
		return "", false
	}
}

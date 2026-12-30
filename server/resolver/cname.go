// CNAME-chain resolution: following chains with the iteration budget,
// detecting followed aliases, and the TLD poison probe.

package resolver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Chaser follows CNAME redirection chains during resolution, up to
// config.DefaultMaxCNAMEChain hops.  It drives the Resolver the same way the
// recursive walk does, so the chain's hops share the cache, the singleflight
// groups and the defense pipeline.
type Chaser struct {
	resolver *Resolver
}

// maxSynthesizedNameLength is the RFC 1035 §2.3.4 wire limit for a domain
// name (255 octets including the root label) — a DNAME substitution beyond it
// fails the query with YXDOMAIN (RFC 6672 §2.2).
const maxSynthesizedNameLength = 255

// cnameAliasFollowed reports whether a CNAME's owner is the target of any
// other CNAME in the answer (i.e. it is an intermediate hop of a chain being
// followed, not a separate alias).
func cnameAliasFollowed(c *dns.CNAME, answer []dns.RR) bool {
	for _, r := range answer {
		if other, ok := r.(*dns.CNAME); ok && other != c {
			if strings.EqualFold(dnsutil.Fqdn(other.Target), dnsutil.Fqdn(c.Header().Name)) {
				return true
			}
		}
	}
	return false
}

// findChainStep inspects one CNAME-chain step's answer: the CNAME owned by
// the queried name (nil when the chain ends here) and whether the answer
// carries terminal records owned by the queried name ITSELF.  A type-only
// terminal check is wrong: an authority that bundles the whole chain into one
// response (CNAME → CNAME → … + terminal A records, RFC 1034 §3.6.2 — e.g.
// CDN aliases like www.iqiyi.com) would otherwise stop the chain on terminal
// records owned by the CNAME target — records the owner-scoped collection in
// resolveInner then drops, serving a CNAME-only answer.  Both the collection
// and the break condition must be owner-scoped.
//
// When the answer carries no CNAME at the queried name, RFC 6672 §3.4 CNAME
// synthesis applies: a bare DNAME whose owner is a proper suffix of the qname
// redirects the query — the synthesized CNAME is returned as the next chain
// step, or yxdomain reports the RFC 6672 §2.2 substitution overflow.
func findChainStep(answer []dns.RR, question Question) (nextCNAME *dns.CNAME, hasTargetType, yxdomain bool) {
	for _, r := range answer {
		if cname, ok := r.(*dns.CNAME); ok {
			if strings.EqualFold(r.Header().Name, question.Name) {
				nextCNAME = cname
			}
			continue
		}
		if dns.RRToType(r) == question.Qtype &&
			strings.EqualFold(r.Header().Name, question.Name) {
			hasTargetType = true
		}
	}
	if nextCNAME == nil && !hasTargetType {
		nextCNAME, yxdomain = synthesizeDNAMECNAME(answer, question)
	}
	return nextCNAME, hasTargetType, yxdomain
}

// synthesizeFromDNAME performs the RFC 6672 §2.2 substitution of one DNAME
// for qname: the qname's labels before the matched owner suffix are
// prepended to the DNAME's target (Table 1: a.example.com. + owner
// example.com. + target example.net. → a.example.net.), TTL from the DNAME
// record.  yxdomain reports the RFC 6672 §2.2 overflow case: the
// substituted name would exceed the RFC 1035 §2.3.4 limit and the query
// must fail with YXDOMAIN.  The caller guarantees owner is a proper
// ancestor of qname (whole labels, owner != qname).
func synthesizeFromDNAME(owner, target string, class uint16, ttl uint32, qname string) (*dns.CNAME, bool) {
	suffix := dnsutil.Fqdn(owner)
	// §2.2 substitution: the qname's labels before the matched suffix are
	// prepended to the DNAME's target.
	substituted := qname[:len(qname)-len(suffix)] + dnsutil.Fqdn(target)
	// Wire length = string length + the root label byte (RFC 1035 §2.3.4).
	if len(substituted)+1 > maxSynthesizedNameLength {
		return nil, true
	}
	return &dns.CNAME{
		Hdr:    dns.Header{Name: qname, Class: class, TTL: ttl},
		Target: substituted,
	}, false
}

// synthesizeDNAMECNAME implements RFC 6672 §2.2/§3.4 CNAME synthesis on
// behalf of clients: when the response carries a bare DNAME whose owner is a
// proper suffix of the queried name (some authorities emit the TTL-0
// synthesized CNAME of §2.4 and it is dropped en route), the resolver
// performs the substitution itself — the qname's labels before the matched
// suffix prepended to the DNAME's target, TTL from the DNAME record.  The
// closest (longest) matching owner wins.  yxdomain reports the RFC 6672 §2.2
// overflow case: the substituted name would exceed the RFC 1035 §2.3.4 limit
// and the query must fail with YXDOMAIN.
func synthesizeDNAMECNAME(answer []dns.RR, question Question) (*dns.CNAME, bool) {
	qname := dnsutil.Fqdn(question.Name)
	var best *dns.DNAME
	for _, r := range answer {
		dname, ok := r.(*dns.DNAME)
		if !ok {
			continue
		}
		owner := dnsutil.Fqdn(dname.Header().Name)
		// §2.2: only whole labels match, and the owner itself is never
		// redirected (Table 1: QNAME == owner → no match).
		if !dnsutil.IsBelow(owner, qname) || dnsutil.Labels(owner) >= dnsutil.Labels(qname) {
			continue
		}
		if best == nil || dnsutil.Labels(dname.Header().Name) > dnsutil.Labels(best.Header().Name) {
			best = dname
		}
	}
	if best == nil {
		return nil, false
	}
	return synthesizeFromDNAME(best.Header().Name, best.Target, best.Hdr.Class, best.Hdr.TTL, qname)
}

// dnameProof collects the answer's DNAME RRsets with their paired RRSIGs —
// the RFC 6672 §2.2 proof records a YXDOMAIN chain result carries.
func dnameProof(answer []dns.RR) []dns.RR {
	sigs := dnssec.CollectRRSIGs(answer)
	var proof []dns.RR
	for _, rr := range answer {
		d, ok := rr.(*dns.DNAME)
		if !ok {
			continue
		}
		proof = append(proof, d)
		for _, sig := range dnssec.FindRRSIGs(sigs, d.Header().Name, dns.TypeDNAME) {
			proof = append(proof, sig)
		}
	}
	return proof
}

// cachedHopResult builds a QueryResult for the CNAME-chain hop question from
// a fresh response-cache entry, or returns nil when the cache cannot serve
// the hop (no store, miss, expired, empty entry, unpack failure).  TTLs are
// rewritten to the entry's remaining TTL so a reused hop never re-enters the
// cache or the client response with more freshness than it has.
func (c *Chaser) cachedHopResult(question Question, ecs *edns.ECSOption) *QueryResult {
	if c.resolver == nil || c.resolver.cache == nil {
		return nil
	}
	// The cache keys canonical qnames — a mixed-case/0x20-cased hop name
	// would always miss (RFC 4343).
	entry, found, expired := c.resolver.cache.Get(zdnsutil.Canonical(question.Name), question.Qtype, question.Qclass, ecs)
	if !found {
		return nil
	}
	if expired {
		// Stale entries keep the middleware's serve-stale semantics — a hop
		// reuse only takes fresh data.
		entry.ReleaseOffsets()
		pool.ReleaseWire(entry.ResponseWire)
		cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
		pool.ReleaseWire(entry.NoDNSSECWire)
		return nil
	}
	// Registered before the resource releases so the shell clears last.
	defer cache.ReleaseEntry(entry)
	defer entry.ReleaseOffsets()
	// cache.Get hands out a pool-owned response-wire copy on every hit; all
	// pooled resources go back on every exit path below (the clones made by
	// withRemaining own their data, and rcode — the last wire read — is
	// captured before any release).
	defer pool.ReleaseWire(entry.ResponseWire)
	defer cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
	defer pool.ReleaseWire(entry.NoDNSSECWire)
	if err := entry.Unpack(); err != nil || (len(entry.Answer) == 0 && len(entry.Authority) == 0) {
		return nil
	}
	remaining := entry.RemainingTTL()
	withRemaining := func(rrs []dns.RR) []dns.RR {
		if len(rrs) == 0 {
			return nil
		}
		out := make([]dns.RR, len(rrs))
		for i, rr := range rrs {
			clone := rr.Clone()
			clone.Header().TTL = remaining
			out[i] = clone
		}
		return out
	}
	rcode := entry.WireRcode()
	if log.IsDebug() {
		log.Debugf("RECURSION: CNAME hop %s %s served from response cache (ttl_remaining=%d)",
			question.Name, dns.TypeToString[question.Qtype], remaining)
	}
	return &QueryResult{
		Answer:     withRemaining(entry.Answer),
		Authority:  withRemaining(entry.Authority),
		Additional: withRemaining(entry.Additional),
		Rcode:      rcode,
		Validated:  entry.Validated,
		// Entry.Validated may rest on the forwarding AD heuristic — the
		// cache entry carries no cryptographic provenance, so the hop must
		// not count toward RFC 8198 wildcard indexing.
		CryptoValidated: false,
		// The suppression mark only exists when crypto proved it (RFC 5155
		// §9.2) — carry it so the chain aggregation stays AD-ineligible.
		DNSSECADSuppressed: entry.ADSuppressed,
		Cacheable:          true,
		Server:             config.ProtoRecursive,
	}
}

// probeTLDForPoison probes the first few TLD servers concurrently for the
// full QNAME and delegates the verdict to security.Detector.IsPoisonedByTLD.
// Any peer's A/AAAA answer is injection evidence (a TLD server never
// legitimately answers a subdomain), so any poisoned verdict forces TCP; the
// concurrent fan-out covers single-server drops that would otherwise
// stretch the probe to its full timeout.
func (r *Recursive) probeTLDForPoison(ctx context.Context, tldServers []string, qname string) bool {
	if !r.poisonguard || len(tldServers) == 0 {
		return false
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, config.DefaultPoisonProbeTimeout)
	defer probeCancel()

	// The walk's address list is unfiltered (it also seeds tldServers for
	// later levels) — skip the unreachable family here too.
	tldServers = filterByFamily(tldServers, r.addressFamily)
	n := min(len(tldServers), config.DefaultPoisonProbeServers)
	verdicts := make(chan bool, n)
	for i := range n {
		server := &config.UpstreamServer{
			Address:  tldServers[i],
			Protocol: config.ProtoUDP,
			Proxy:    r.resolver.recursiveProxyURL,
		}
		go func() {
			defer zdnsutil.HandlePanic("TLD poison probe")
			msg := pool.DefaultMessage.Get()
			defer pool.DefaultMessage.Put(msg)
			dnsutil.SetQuestion(msg, dnsutil.Fqdn(qname), dns.TypeA)
			msg.RecursionDesired = false
			msg.UDPSize = pool.RecursiveUDPBufferSize

			result := r.resolver.queryClient.ExecuteQuery(probeCtx, msg, server)
			if result.Error != nil || result.Response == nil {
				verdicts <- false
				return
			}
			defer pool.DefaultMessage.Put(result.Response)
			if r.resolver.validator.Poisonguard.IsPoisonedByTLD(result.Response, qname) {
				if log.IsDebug() {
					log.Debugf("RECURSION: poison probe detected A/AAAA for %s from TLD server %s, forcing TCP",
						qname, tldServers[i])
				}
				verdicts <- true
				return
			}
			verdicts <- false
		}()
	}
	// Drain as verdicts arrive (buffered — every probe sends exactly one).
	// A single poisoned verdict is conclusive: return immediately, letting
	// the deferred probeCancel abort the remaining probes instead of
	// waiting out their timeouts alongside the concurrent data query.
	// Once a first clean TLD reply arrives, bound the remaining wait by a
	// short grace window: GFW injection arrives within tens of ms (always
	// closer than overseas TLDs), so a single blackholed/packet-lossy TLD
	// server must not pin clean queries to the full DefaultPoisonProbeTimeout.
	var graceCh <-chan time.Time
	var graceTimer *time.Timer
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()
	for range n {
		select {
		case poisoned := <-verdicts:
			if poisoned {
				return true
			}
			if graceTimer == nil {
				graceTimer = time.NewTimer(config.DefaultPoisonProbeGrace)
				graceCh = graceTimer.C
			}
		case <-graceCh:
			return false
		}
	}
	return false
}

func (c *Chaser) resolve(ctx context.Context, question Question, ecs *edns.ECSOption) QueryResult {
	// No singleflight dedup: every query walks independently; the delegation
	// and NS-address caches deduplicate once a walk completes.
	return c.resolveInner(ctx, question, ecs)
}

// resolveInner performs the actual CNAME-chain resolution.
func (c *Chaser) resolveInner(ctx context.Context, question Question, ecs *edns.ECSOption) QueryResult {
	var allAnswers []dns.RR
	var finalAuthority, finalAdditional []dns.RR
	var finalECSResponse *edns.ECSOption
	var usedServer string
	var poisonOccurred bool
	allValidated := true
	// RFC 5155 §9.2: one AD-ineligible (opt-out-suppressed) hop makes the
	// whole chain AD-ineligible — sticky OR, the complement of the
	// Validated fold below.
	allADSuppressed := false
	// CryptoValidated aggregates only hop-level cryptographic verdicts — a
	// single heuristic-validated (or provenance-unknown hop-cache) hop
	// clears it, so the chain result never feeds RFC 8198 wildcard indexing
	// from unauthenticated data.
	allCryptoValidated := true
	var finalRcode uint16
	var allDNSSECEDE uint16
	// RFC 6840 §3.1: the failing (signer zone, key tag) of the DNSSEC
	// validation failure rides the chain like the EDE — Resolver.Query's
	// recordFailure keys the bad cache on it.
	var allDNSSECSigner string
	var allDNSSECKeyTag uint16
	// RFC 9824 §5.1: a restored NXDOMAIN rides the chain — only the terminal
	// hop can carry an NXDOMAIN rcode (the chain breaks there), so OR-ing the
	// hop flags keeps the CO-bit contract intact through the final result.
	chainCompactRestored := false
	truncated := false
	var finalDenialProof []dns.RR
	// A single no-cache hop (a cascaded fallback mark) poisons the whole
	// chain: propagate the first no-cache EDE and drop aggregate
	// cacheability so the merged answer inherits it.
	var noCacheEDE *dns.EDE
	allCacheable := true

	currentQuestion := question
	var visitedCNAMEs [config.DefaultMaxCNAMEChain]string
	visitedCount := 0

	chainExhausted := true
	for cnameDepth := range config.DefaultMaxCNAMEChain {
		select {
		case <-ctx.Done():
			return QueryResult{Cacheable: true, Err: ctx.Err()}
		default:
		}

		currentName := zdnsutil.Canonical(currentQuestion.Name)
		if slices.Contains(visitedCNAMEs[:visitedCount], currentName) {
			if log.IsDebug() {
				log.Debugf("RECURSION: CNAME loop detected for %s", currentName)
			}
			return QueryResult{Cacheable: true, Err: fmt.Errorf("CNAME loop detected: %s", currentName)}
		}
		visitedCNAMEs[visitedCount] = currentName
		visitedCount++
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME step %d/%d: resolving %s %s", cnameDepth+1, config.DefaultMaxCNAMEChain, currentQuestion.Name, dns.TypeToString[currentQuestion.Qtype])
		}

		// When hijack was detected anywhere in the CNAME chain,
		// subsequent CNAME targets also use TCP so GFW cannot
		// inject at the authoritative level (where hijack
		// detection can't distinguish real from spoofed answers).
		forceTCP := poisonOccurred

		var qr QueryResult
		served := false
		// Serve the hop from the response cache when a fresh entry exists:
		// CNAME targets are heavily shared across source domains, so a warm
		// entry for the target saves the entire hop walk (the same use-own-
		// cache-first behaviour RFC 1034 §5.3.3 expects of a resolver).
		// Skipped under TCP-forced chains: after poison detection every hop
		// re-resolves over TCP for a fresh, injection-free answer.
		if !forceTCP {
			if hop := c.cachedHopResult(currentQuestion, ecs); hop != nil {
				qr = *hop
				served = true
			}
		}
		if !served {
			qr = c.resolver.recursive.resolve(ctx, currentQuestion, ecs, 0, forceTCP, false)
			if qr.Err != nil {
				// The failing hop's DNSSEC EDE and RFC 6840 §3.1 identity must
				// reach Resolver.Query's failure recording — drop neither.
				return QueryResult{Cacheable: true, Err: qr.Err, DNSSECEDE: qr.DNSSECEDE, DNSSECSigner: qr.DNSSECSigner, DNSSECKeyTag: qr.DNSSECKeyTag}
			}
		}
		if qr.Truncated {
			// Any step's TC signal must reach the client — retry logic
			// depends on it.
			truncated = true
		}

		if usedServer == "" {
			usedServer = qr.Server
		}
		if qr.DNSSECEDE != 0 {
			allDNSSECEDE = qr.DNSSECEDE
			allDNSSECSigner = qr.DNSSECSigner
			allDNSSECKeyTag = qr.DNSSECKeyTag
		}
		if qr.UpstreamEDE != nil && noCacheEDE == nil && edns.IsZJDNSNoCacheEDE(qr.UpstreamEDE) {
			noCacheEDE = qr.UpstreamEDE
		}
		if !qr.Cacheable {
			allCacheable = false
		}
		if qr.Poisoned {
			poisonOccurred = true
		}
		if !qr.Validated {
			allValidated = false
		}
		if qr.DNSSECADSuppressed {
			allADSuppressed = true
		}
		if !qr.CryptoValidated {
			allCryptoValidated = false
		}
		if qr.ECS != nil {
			finalECSResponse = qr.ECS
		}
		finalRcode = qr.Rcode
		if qr.CompactRestored {
			chainCompactRestored = true
		}

		for _, rr := range qr.Answer {
			h := rr.Header()
			// Keep every CNAME that participates in the chain (owner is an
			// alias being followed), not just the current owner — a
			// synthesized multi-hop chain (CNAME1 → CNAME2 → A) would
			// otherwise lose the intermediate CNAMEs.
			if cname, ok := rr.(*dns.CNAME); ok {
				if strings.EqualFold(h.Name, currentQuestion.Name) || cnameAliasFollowed(cname, qr.Answer) {
					// Dedup: an intermediate hop's CNAME is collected once as
					// an alias target and again as the next step's owner —
					// serve it once (the chain now follows bundled multi-hop
					// answers instead of breaking on type-only matches).
					dup := false
					for _, existing := range allAnswers {
						if ec, ok := existing.(*dns.CNAME); ok && strings.EqualFold(ec.Header().Name, h.Name) {
							dup = true
							break
						}
					}
					if !dup {
						allAnswers = append(allAnswers, rr)
					}
				}
				continue
			}
			// Owner must be the current CNAME target: a type-only match
			// would surface unrelated same-type records from other owners
			// into the chain.
			if strings.EqualFold(h.Name, currentQuestion.Name) {
				allAnswers = append(allAnswers, rr)
			}
		}
		finalAuthority = qr.Authority
		finalAdditional = qr.Additional
		// RFC 8198: the terminal hop's verified denial proof feeds the
		// aggressive-negative index — only the hop that produced the
		// negative answer carries it.
		finalDenialProof = qr.DenialProof

		nextCNAME, hasTargetType, yxdomain := findChainStep(qr.Answer, currentQuestion)

		// RFC 6672 §3.4.1 step 1: when the current answer neither carries a
		// CNAME nor redirects through one of its own DNAMEs, a previously
		// harvested CACHED DNAME whose owner is the qname's closest ancestor
		// still redirects — the same §2.2 substitution as the in-answer path.
		var cachedDNAMEProof []dns.RR
		if nextCNAME == nil && !hasTargetType && !yxdomain {
			if synth, proof, yx := c.resolver.recursive.cachedDNAMECNAME(currentQuestion); yx {
				yxdomain = true
				cachedDNAMEProof = proof
			} else if synth != nil {
				nextCNAME = synth
			}
		}

		// RFC 6672 §2.2: the DNAME substitution would exceed the 255-octet
		// name limit — fail the chain with YXDOMAIN, carrying the DNAME and
		// its signature as the proof.  Never cached: the result is a
		// synthetic negative no store path expects.
		if yxdomain {
			if log.IsDebug() {
				log.Debugf("RECURSION: DNAME substitution for %s exceeds the 255-octet name limit — YXDOMAIN (RFC 6672 §2.2)", currentName)
			}
			proof := dnameProof(qr.Answer)
			if len(proof) == 0 {
				proof = cachedDNAMEProof // synthesis came from the cached DNAME
			}
			return QueryResult{Cacheable: false, Answer: proof, Authority: finalAuthority, Additional: finalAdditional, Rcode: dns.RcodeYXDomain, Validated: allValidated, CryptoValidated: allCryptoValidated, DNSSECADSuppressed: allADSuppressed, ECS: finalECSResponse, Server: usedServer, Poisoned: poisonOccurred, UpstreamEDE: noCacheEDE, DNSSECEDE: allDNSSECEDE, Truncated: truncated}
		}

		// RFC 6672 §3.4: a synthesized CNAME is client-visible — append it
		// when it came from DNAME synthesis rather than the answer (the
		// received CNAMEs were collected above; identity check tells the
		// two apart).
		if nextCNAME != nil && !slices.Contains(qr.Answer, dns.RR(nextCNAME)) {
			allAnswers = append(allAnswers, nextCNAME)
		}

		if hasTargetType || currentQuestion.Qtype == dns.TypeCNAME || nextCNAME == nil {
			chainExhausted = false
			break
		}

		currentQuestion = Question{
			Name:   nextCNAME.Target,
			Qtype:  question.Qtype,
			Qclass: question.Qclass,
			CD:     question.CD,
		}
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME chain: %s → %s", currentName, nextCNAME.Target)
		}
	}

	if chainExhausted {
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME chain exhausted (max=%d) for %s", config.DefaultMaxCNAMEChain, zdnsutil.Canonical(question.Name))
		}
		// A chain that exceeded DefaultMaxCNAMEChain ends mid-walk: the
		// collected CNAME-only partial answer is NOT the terminal answer an
		// A question asked for.  Marking it uncacheable keeps the partial
		// chain from being served for the whole entry TTL as if it were
		// final (the loop case above errors out — exhaustion is its
		// unmarked sibling); the walk result still reaches the client
		// (partial chain + warn, per the package contract).
		allCacheable = false
	}
	return QueryResult{Cacheable: allCacheable, Answer: allAnswers, Authority: finalAuthority, Additional: finalAdditional, Rcode: finalRcode, Validated: allValidated, CryptoValidated: allCryptoValidated, DNSSECADSuppressed: allADSuppressed, ECS: finalECSResponse, Server: usedServer, Poisoned: poisonOccurred, UpstreamEDE: noCacheEDE, DNSSECEDE: allDNSSECEDE, DNSSECSigner: allDNSSECSigner, DNSSECKeyTag: allDNSSECKeyTag, Truncated: truncated, DenialProof: finalDenialProof, CompactRestored: chainCompactRestored}
}

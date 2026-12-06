// CNAME-chain resolution: following chains with the iteration budget,
// detecting followed aliases, and the TLD poison probe.

package resolver

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// CNAME handles CNAME record chasing during DNS resolution, following the
// redirection chain up to config.DefaultMaxCNAMEChain hops. Defined in the same
// file as Recursive because CNAME resolution depends directly on recursive
// resolution (c.resolve → r.resolve). Splitting into a separate file would
// add unnecessary indirection without reducing coupling.
type CNAME struct {
	resolver *Resolver
}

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
func findChainStep(answer []dns.RR, question Question) (nextCNAME *dns.CNAME, hasTargetType bool) {
	for _, r := range answer {
		if cname, ok := r.(*dns.CNAME); ok {
			if strings.EqualFold(r.Header().Name, question.Name) {
				nextCNAME = cname
			}
		} else if dns.RRToType(r) == question.Qtype &&
			strings.EqualFold(r.Header().Name, question.Name) {
			hasTargetType = true
		}
	}
	return nextCNAME, hasTargetType
}

// cachedHopResult builds a QueryResult for the CNAME-chain hop question from
// a fresh response-cache entry, or returns nil when the cache cannot serve
// the hop (no store, miss, expired, empty entry, unpack failure).  TTLs are
// rewritten to the entry's remaining TTL so a reused hop never re-enters the
// cache or the client response with more freshness than it has.
func (c *CNAME) cachedHopResult(question Question, ecs *edns.ECSOption) *QueryResult {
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
		return nil
	}
	defer entry.ReleaseOffsets()
	// cache.Get hands out a pool-owned response-wire copy on every hit; both
	// pooled resources go back on every exit path below (the clones made by
	// withRemaining own their data, and rcode — the last wire read — is
	// captured before any release).
	defer pool.ReleaseWire(entry.ResponseWire)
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
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME hop %s %s served from response cache (ttl_remaining=%d)",
				question.Name, dns.TypeToString[question.Qtype], remaining)
		}
	}
	return &QueryResult{
		Answer:     withRemaining(entry.Answer),
		Authority:  withRemaining(entry.Authority),
		Additional: withRemaining(entry.Additional),
		Rcode:      rcode,
		Validated:  entry.Validated,
		Cacheable:  true,
		Server:     config.ProtoRecursive,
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
	for range n {
		if <-verdicts {
			return true
		}
	}
	return false
}

func (c *CNAME) resolve(ctx context.Context, question Question, ecs *edns.ECSOption) QueryResult {
	// No singleflight dedup: every query walks independently; the delegation
	// and NS-address caches deduplicate once a walk completes.
	return c.resolveInner(ctx, question, ecs)
}

// resolveInner performs the actual CNAME-chain resolution.
func (c *CNAME) resolveInner(ctx context.Context, question Question, ecs *edns.ECSOption) QueryResult {
	var allAnswers []dns.RR
	var finalAuthority, finalAdditional []dns.RR
	var finalECSResponse *edns.ECSOption
	var usedServer string
	var poisonOccurred bool
	allValidated := true
	var finalRcode uint16
	var allDNSSECEDE uint16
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
				return QueryResult{Cacheable: true, Err: qr.Err}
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
		if qr.ECS != nil {
			finalECSResponse = qr.ECS
		}
		finalRcode = qr.Rcode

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

		nextCNAME, hasTargetType := findChainStep(qr.Answer, currentQuestion)

		if hasTargetType || currentQuestion.Qtype == dns.TypeCNAME || nextCNAME == nil {
			chainExhausted = false
			break
		}

		currentQuestion = Question{
			Name:   nextCNAME.Target,
			Qtype:  question.Qtype,
			Qclass: question.Qclass,
		}
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME chain: %s → %s", currentName, nextCNAME.Target)
		}
	}

	if chainExhausted {
		if log.IsDebug() {
			log.Debugf("RECURSION: CNAME chain exhausted (max=%d) for %s", config.DefaultMaxCNAMEChain, zdnsutil.Canonical(question.Name))
		}
	}
	return QueryResult{Cacheable: allCacheable, Answer: allAnswers, Authority: finalAuthority, Additional: finalAdditional, Rcode: finalRcode, Validated: allValidated, ECS: finalECSResponse, Server: usedServer, Poisoned: poisonOccurred, UpstreamEDE: noCacheEDE, DNSSECEDE: allDNSSECEDE, Truncated: truncated, DenialProof: finalDenialProof}
}

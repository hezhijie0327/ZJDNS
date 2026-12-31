package resolver

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"
	"zjdns/internal/pool"
	"zjdns/internal/statestore"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// pendingChainUpdate is a deferred DNSSEC chain update for a zone cut whose
// referral carried no DS records: the authenticated no-DS proof needs a
// network query to the parent, so the update keeps running in the background
// while the walk proceeds to the child level — the proof overlaps the
// next-level fan-out instead of serializing before it.  Joined (and the
// delegation stored) right after the next query returns, before the chain is
// read again.  The referral response stays owned by the pending update — Put
// only after the join.
type pendingChainUpdate struct {
	done     chan struct{}
	response *dns.Msg // referral response still read by the background update
	zone     string
	parent   string
	nsNames  []*dns.NS
	addrs    []string
	verdict  defense.Verdict
}

// Recursive performs iterative DNS resolution by walking the root, TLD, and
// authoritative nameserver hierarchy. When DNSSEC validation is enabled, it
// builds a cryptographic chain of trust at each delegation step.
//
// Both root servers and per-nameserver addresses share the same latency-sorted
// cache mechanism: per-type TypeA/TypeAAAA entries + per-IP latency map. The
// client-facing A/AAAA answers are reordered fastest-first by the cache at
// Get() time (cache.sortAnswerByLatency); the NS addresses below are ordered
// by the resolver's own sortAddrsByLatency.
type Recursive struct {
	resolver    *Resolver
	cache       cache.Store
	ctx         context.Context                       // lifecycle context for background probes
	delegations *lrumap.Map[string, *delegationEntry] // zone-cut delegation cache (zone → NS names + DS)

	// spill is the delegation disk tier: evicted-but-fresh delegations land
	// here and are promoted back on a lookup miss.  nil when no unified
	// state file is configured.
	spill *statestore.Namespace

	// spillW drains delegation eviction writes off the delegations mutex —
	// a synchronous WriteAt under that lock would block every
	// lookupDelegation on the recursive hot path.
	spillW *statestore.Writer

	dnssecEnforce bool     // from protocol=recursive upstream
	spoofguard    bool     // from protocol=recursive upstream
	splitguard    bool     // from protocol=recursive upstream
	poisonguard   bool     // from protocol=recursive upstream
	hopguard      bool     // from protocol=recursive upstream
	capsguard     bool     // from protocol=recursive upstream
	mqtype        []uint16 // RFC 10029 MQTYPE-Query types (from protocol=recursive upstream)
	// addressFamily restricts fan-out to one family ("dual"|"ipv4"|"ipv6",
	// from server.features.address_family — explicit operator choice).
	addressFamily string

	// rootCache memoizes lookupRootServers' result: the root set changes at
	// most monthly, but the uncached path issues 13 names × 2 types = 26
	// spill-tier lookups per recursive query.
	rootCacheMu   sync.Mutex
	rootCache     []string
	rootCacheTime int64 // log.NowUnix() of the cache fill

	// dnskeyFlight deduplicates concurrent DNSKEY fetches per zone.  The
	// zone-key cache only deduplicates AFTER a fetch succeeds, so a
	// cold-cache burst of concurrent walks would otherwise fire
	// N×len(nameservers) parallel upstream DNSKEY queries — the DNSSEC burst
	// amplifier behind multi-hundred-MB transient heap spikes under load.
	dnskeyFlightOnce sync.Once
	dnskeyFlight     *pending.ResultGroup[string, []*dns.DNSKEY]

	// nsAddrFlight deduplicates concurrent NS-address walks per (name,
	// qtype): without it, a delegation whose authorities never resolve
	// respawns the full walk for every level and client.
	nsAddrFlightOnce sync.Once
	nsAddrFlight     *pending.ResultGroup[string, nsAddrFlightResult]

	// nsAddrFmt memoizes the formatted "ip:port" address strings per NS
	// name.  lookupNSAddrsFromCache otherwise re-runs GetTypes + Unpack +
	// netip.String + JoinHostPort for every cached NS-name hit on every
	// walk level.  Entries are trusted for DefaultNSAddrFmtTTL, far
	// inside the underlying records' stale window.
	nsAddrFmt *lrumap.Map[string, *nsAddrFmtEntry]

	// dnames caches validated DNAME RRsets harvested from walk answers —
	// the RFC 6672 §3.4.1 step 1 source for chain-step synthesis when the
	// current answer carries no DNAME of its own.  See dname_cache.go.
	dnames *lrumap.Map[dnameCacheKey, *dnameEntry]

	// inFlightQueries counts recursive fan-out queries currently in flight
	// across all walks.  queryNameserversConcurrent drops new queries above
	// config.DefaultMaxRecursiveInflightQueries — the last-line amplifier
	// guard under the NS-address singleflight.
	inFlightQueries atomic.Int64

	// refreshInflight counts delegation refresh-ahead walks (bounded by
	// config.DefaultDelegationRefreshMaxInflight) — see maybeRefreshDelegation.
	refreshInflight atomic.Int64
}

// nsAddrFmtEntry is one memoized NS-address string set.
type nsAddrFmtEntry struct {
	ts    int64 // log.NowUnix() at memoization
	addrs []string
}

// resolve walks the root→TLD→authoritative hierarchy for a single question.
// infra marks an infrastructure walk (NS-address resolution): its fan-outs
// race a smaller first batch and never widen — root/TLD servers answer from
// any racer and the extra candidates were pure cancel churn.
func (r *Recursive) resolve(ctx context.Context, question Question, ecs *edns.ECSOption, depth int, forceTCP, infra bool) QueryResult {
	if depth > config.DefaultMaxRecursionDepth {
		if log.IsDebug() {
			log.Debugf("RECURSION: depth exceeded (depth=%d, max=%d) for %s", depth, config.DefaultMaxRecursionDepth, question.Name)
		}
		return QueryResult{Cacheable: true, Err: fmt.Errorf("recursion depth exceeded: %d", depth)}
	}

	qname := dnsutil.Fqdn(question.Name)
	question.Name = qname
	nameservers := r.lookupRootServers()
	currentDomain := "."
	normalizedQname := zdnsutil.Canonical(qname)

	// poisonSeen is set to true when any VerdictPoisoned is observed at any
	// delegation level, including through internal TCP restarts.  The CNAME
	// resolver uses this to force TCP for subsequent CNAME targets.
	var poisonSeen bool

	// QNAME minimisation (RFC 9156). Only applied at the top-level resolve
	// call (depth == 0). Internal infrastructure queries (NS address
	// resolution, CNAME follow-up) use full QNAME.
	qnameMinimise := depth == 0 && r.resolver != nil
	var minimiseSteps int

	// tldServers saves the TLD nameservers for the hijack probe.
	var tldServers []string

	// poisonProbed records that this walk already ran the TLD hijack probe;
	// a positive verdict is persisted in forceTCP, so probing once per walk
	// is sufficient — re-probing the same TLD servers for the same qname at
	// every full-QNAME level would only re-pay their straggler latency.
	var poisonProbed bool

	if log.IsDebug() {
		log.Debugf("RECURSION: depth=%d, querying %s (type=%s, tcp=%t, zone=%s, ns=%v)", depth, question.Name, dns.TypeToString[question.Qtype], forceTCP, currentDomain, nameservers)
	}

	// Initialize DNSSEC trust chain with root trust anchors (when available).
	chain := &dnssecChain{forceTCP: forceTCP}

	// Delegation cache: if a cached zone cut exists for an ancestor of the
	// qname, start the walk from the deepest fresh zone instead of the root.
	if record, ok := r.lookupDelegation(qname, question.Qtype); ok {
		if err := r.applyDelegationStart(&nameservers, &currentDomain, &tldServers, chain, record); err == nil {
			minimiseSteps = 0 // restart minimisation schedule from new zone
			if log.IsDebug() {
				log.Debugf("RECURSION: delegation cache hit for %s — starting walk at zone=%s", question.Name, currentDomain)
			}
		}
	}

	// Root-domain query (normalizedQname is empty for the root zone ".").
	if normalizedQname == "." {
		response, verdict, err := r.queryNameserversConcurrent(ctx, nameservers, question, ecs, forceTCP, currentDomain, r.resolver.validator.Poisonguard, infra)
		if verdict == defense.VerdictPoisoned {
			poisonSeen = true
			// A successful-but-poisoned UDP response for the root zone must
			// restart over TCP like any other level — the main loop handles
			// VerdictPoisoned regardless of err, and this success path must
			// not serve or cache the poisoned answer.
			if !forceTCP {
				if response != nil {
					pool.DefaultMessage.Put(response)
				}
				qr := r.resolve(ctx, question, ecs, depth, true, infra)
				qr.Poisoned = true
				return qr
			}
		}
		if err != nil {
			if verdict == defense.VerdictPoisoned && !forceTCP {
				if log.IsDebug() {
					log.Debugf("RECURSION: poisonguard triggered TCP fallback for %s (zone=.)", question.Name)
				}
				qr := r.resolve(ctx, question, ecs, depth, true, infra)
				qr.Poisoned = true
				return qr
			}
			return QueryResult{Cacheable: true, Poisoned: poisonSeen, Err: fmt.Errorf("root domain query: %w", err)}
		}
		cryptoValidated := r.isValidWithDNSSEC(response, currentDomain, chain)
		// Root NODATA: the main loop's denial validation
		// (validateNODATAWithNSEC) never ran for the root branch — a signed
		// root denial served unvalidated with no RFC 8198 aggressive-cache
		// proof, unlike the same answer for any deeper name.  The shared
		// helper consults the draft §8.2 guard; chain.childDS is empty at
		// the root, so the guard no-ops (the trust-anchor match is the
		// root's whole advertisement check).
		var denialProof []dns.RR
		if len(response.Answer) == 0 {
			cryptoValidated, denialProof = r.validateNODATAWithNSEC(ctx, response, nameservers, currentDomain, chain, cryptoValidated)
		}
		ecsResponse := r.resolver.edns.ParseFromDNS(response)
		rcode := response.Rcode
		truncated := response.Truncated
		answer, authority, additional := response.Answer, response.Ns, response.Extra
		pool.DefaultMessage.Put(response)
		qr := QueryResult{Cacheable: true, Answer: answer, Authority: authority, Additional: additional, Rcode: rcode, Validated: cryptoValidated, CryptoValidated: cryptoValidated, ECS: ecsResponse, Server: config.ProtoRecursive, Poisoned: poisonSeen, DNSSECEDE: chain.lastEDECode, DNSSECSigner: chain.lastSigner, DNSSECKeyTag: chain.lastKeyTag, DNSSECADSuppressed: chain.adSuppressed, DenialProof: denialProof, Truncated: truncated}
		return qr
	}

	// pendingChain is a DNSSEC chain update deferred from the previous
	// delegation (no-DS proof running in the background); keyPrefetchDone
	// signals this level's DNSKEY prefetch goroutine.  They never run
	// together: the prefetch only fires once the prior update has been joined.
	// probeDone carries the overlapped TLD hijack-probe verdict (see below).
	var pendingChain *pendingChainUpdate
	var keyPrefetchDone chan struct{}
	var probeDone chan bool

	for {
		select {
		case <-ctx.Done():
			// Join a deferred chain update before dying: its goroutine writes
			// to chain and holds a pooled response that must be returned.
			if pendingChain != nil {
				<-pendingChain.done
				pool.DefaultMessage.Put(pendingChain.response)
			}
			return QueryResult{Cacheable: true, Poisoned: poisonSeen, Err: ctx.Err()}
		default:
		}

		// DNSKEY prefetch: the first signed-zone query at a level otherwise
		// serializes a DNSKEY fetch after the data response arrives
		// (isDNSSECValid → ensureZoneDNSKEYs) — one extra RTT per cold zone.
		// Fire the fetch now so it overlaps this level's fan-out query; the
		// singleflight inside ensureZoneDNSKEYs dedupes concurrent walks.
		// Skipped while a chain update is still pending: it owns chain and
		// determines whether this zone is signed at all.  The root-start case
		// has no childDS yet (no delegation has been seen), but the root zone
		// is always signed and its keys are needed to verify the first
		// delegation — without this branch the walk paid one serial root
		// DNSKEY RTT inside updateDNSSECChain.  Non-root starts keep the
		// childDS requirement: a delegation-cache start on an unsigned zone
		// carries empty DS and would otherwise fire a wasted DNSKEY query.
		if pendingChain == nil && r.resolver.validator.Crypto != nil &&
			len(chain.zoneDNSKEYs) == 0 && !chain.dsPresentButUnverified &&
			(len(chain.childDS) > 0 || currentDomain == config.DNSRootZone) {
			keyPrefetchDone = make(chan struct{})
			go func() {
				defer zdnsutil.HandlePanic("DNSKEY prefetch")
				defer close(keyPrefetchDone)
				r.ensureZoneDNSKEYs(ctx, nameservers, currentDomain, chain)
			}()
		}

		var queryQuestion Question
		queryQuestion, minimiseSteps = r.applyQnameMinimisation(question, qname, currentDomain, qnameMinimise, minimiseSteps)

		// When QNAME minimisation exposes the full QNAME at a
		// non-authoritative zone (root/TLD/intermediate), probe
		// the servers we are about to query.  A legitimate
		// delegation server never returns A/AAAA for a
		// subdomain — if it does, the GFW is injecting at this
		// level.  The probe runs at most once per walk — at the
		// first level exposing the full QNAME (delegation-cache
		// starts probe at the authoritative level instead).
		// The probe overlaps this level's data query instead of
		// serializing before it: the verdict is joined right after
		// the query returns, and a positive verdict discards the
		// (possibly injected) UDP answer and restarts the walk over
		// TCP — the probe hits the same servers as the data query,
		// so an injection that corrupts the answer also corrupts the
		// probe and is detected.
		levelCtx := ctx
		var levelCancel context.CancelFunc
		if !forceTCP && qnameMinimise && !poisonProbed &&
			strings.EqualFold(queryQuestion.Name, qname) &&
			len(tldServers) > 0 {
			poisonProbed = true
			levelCtx, levelCancel = context.WithCancel(ctx)
			probeDone = make(chan bool, 1)
			go func() {
				defer zdnsutil.HandlePanic("TLD poison probe")
				poisoned := r.probeTLDForPoison(ctx, tldServers, qname)
				if poisoned {
					// Abort the in-flight UDP authority race as soon as
					// the TLD probe sees injection — waiting out a 500ms
					// spoofguard collect window for a UDP answer we are
					// about to discard adds pure latency.
					levelCancel()
				}
				probeDone <- poisoned
			}()
		}

		response, verdict, err := r.queryNameserversConcurrent(levelCtx, nameservers, queryQuestion, ecs, forceTCP, currentDomain, r.resolver.validator.Poisonguard, infra)
		if levelCancel != nil {
			levelCancel()
		}
		// The verify memo deduplicates verifications of ONE response — clear
		// it as each new response arrives: a Put-and-continue at a later
		// level recycles the pointer, and a pool Get may hand it back with
		// different content that would inherit the stale verdict.
		chain.verifyMemo = dnssecVerifyMemo{}

		// Join the level's DNSKEY prefetch before anything touches chain —
		// from here on the main goroutine owns chain again.  The wait is
		// normally zero: the fetch overlapped the fan-out query above.
		if keyPrefetchDone != nil {
			<-keyPrefetchDone
			keyPrefetchDone = nil
		}
		// Join a chain update deferred from the previous delegation (no-DS
		// proof) and store its delegation now — the proof overlapped this
		// level's query instead of serializing before the walk continued.
		if pendingChain != nil {
			<-pendingChain.done
			if len(pendingChain.addrs) > 0 {
				r.storeDelegation(pendingChain.zone, pendingChain.parent, pendingChain.nsNames, pendingChain.addrs, chain, pendingChain.verdict)
			}
			pool.DefaultMessage.Put(pendingChain.response)
			pendingChain = nil
		}

		// Join the overlapped hijack probe before anything reads the
		// response: a positive verdict means this level is injecting,
		// so the UDP answer is dropped and the walk restarts over TCP
		// (same recovery as the per-response VerdictPoisoned path below).
		if probeDone != nil {
			if <-probeDone {
				if log.IsDebug() {
					log.Debugf("RECURSION: poisonguard probe detected injection for %s (zone=%s) — restarting over TCP", question.Name, currentDomain)
				}
				if response != nil {
					pool.DefaultMessage.Put(response)
				}
				qr := r.resolve(ctx, question, ecs, depth, true, infra)
				qr.Poisoned = true
				return qr
			}
			probeDone = nil
		}

		// ── Single TCP fallback decision point ──────────────────────
		// If any response at this delegation level was flagged as
		// hijack, restart the ENTIRE resolution via TCP.  GFW cannot
		// inject TCP responses, so all subsequent levels (including
		// authoritative) are protected.
		if verdict == defense.VerdictPoisoned {
			poisonSeen = true
			if !forceTCP {
				if log.IsDebug() {
					log.Debugf("RECURSION: poisonguard triggered TCP fallback for %s (zone=%s)", question.Name, currentDomain)
				}
				if response != nil {
					pool.DefaultMessage.Put(response)
				}
				qr := r.resolve(ctx, question, ecs, depth, true, infra)
				qr.Poisoned = true
				return qr
			}
		}

		if err != nil {
			return QueryResult{Cacheable: true, Poisoned: poisonSeen, Err: fmt.Errorf("query %s: %w", currentDomain, err)}
		}
		// ── End TCP fallback ────────────────────────────────────────

		// Cryptographic DNSSEC validation at this delegation level
		cryptoValidated := r.isValidWithDNSSEC(response, currentDomain, chain)
		ecsResponse := r.resolver.edns.ParseFromDNS(response)

		// RFC 10029: warm the merged types and strip them from the
		// client-facing answer — the strip uses the completed list, never
		// r.mqtype, which would remove the primary records.  The bogus gate
		// lives inside warmFromMQResponse; the per-level signal is
		// chain.levelValidationFailed (lastEDECode is not written on the
		// plain bogus flavors), derived to a synthetic EDE so both call
		// sites share the funnel gate.
		if len(r.mqtype) > 0 {
			if mqr, invalid := parseMQResponse(response); mqr != nil && !invalid {
				warmEDE := uint16(0)
				if chain.levelValidationFailed {
					warmEDE = dns.ExtendedErrorDNSBogus
				}
				r.resolver.warmFromMQResponse(response, queryQuestion.Name, queryQuestion.Qclass, mqr, ecs, ecsResponse, cryptoValidated, warmEDE, chain.adSuppressed)
				response.Answer = stripMQBundled(response.Answer, mqr.Types)
				// The strip mutates the answer the level-gate verdict was
				// computed over — drop the memo so processAnswerWithDNSSEC
				// re-verifies the surviving RRsets instead of inheriting a
				// verdict that may include a bogus bundled RRset.
				chain.verifyMemo = dnssecVerifyMemo{}
			}
		}

		validated := cryptoValidated

		if r.shouldRetryMinimisedQname(queryQuestion.Name, qname, qnameMinimise, response, normalizedQname) {
			pool.DefaultMessage.Put(response)
			minimiseSteps = config.DefaultQnameMinimiseCount
			continue
		}

		// RFC 9156 §2.3: when a minimised name returns NXDOMAIN,
		// the intermediate label is not a delegation point.
		// Jump to the full QNAME to avoid querying every
		// non-existent label individually (performance trade-off:
		// §2.3 permits exposing multiple labels per iteration).
		if qnameMinimise && !strings.EqualFold(queryQuestion.Name, qname) && response.Rcode == dns.RcodeNameError {
			pool.DefaultMessage.Put(response)
			minimiseSteps = config.DefaultQnameMinimiseCount
			continue
		}

		if termRes := r.processAnswerWithDNSSEC(ctx, response, nameservers, question, currentDomain, ecs, forceTCP, poisonSeen, chain, &validated, ecsResponse, depth); termRes != nil {
			return *termRes
		}

		validated, denialProof := r.validateNODATAWithNSEC(ctx, response, nameservers, currentDomain, chain, validated)

		// RFC 9824 §5.1: a cryptographically valid compact NODATA proof
		// (NSEC/NSEC3 carrying the NXNAME bit) signals a nonexistent name —
		// restore the NXDOMAIN semantic for the client, the negative cache
		// and the minimisation logic below.  compactRestored rides on the
		// terminal result so the cache honours the CO-bit contract.
		compactRestored := r.restoreCompactNXNAME(response, validated, currentDomain)

		// An authoritative NODATA whose SOA owner is the minimised qname
		// proves the qname is a zone apex — a parent server that also hosts
		// the child zone answered from its child-zone copy instead of
		// referring (RFC 1034 §4.3.2; e.g. CNNIC's cn/com.cn platform).
		// Advance the walk through the zone cut below instead of skipping
		// it — skipping breaks DNSSEC: the no-DS denial for names below the
		// cut is signed by the skipped zone's DNSKEY, which the chain never
		// verified.
		apexCut := qnameMinimise && !strings.EqualFold(queryQuestion.Name, qname) &&
			isApexSOANODATA(response, queryQuestion.Name)

		bestMatch, bestNSRecords, cont, termRes := r.collectBestNSMatch(response, currentDomain, normalizedQname, queryQuestion.Name, qname, qnameMinimise, validated, poisonSeen, ecsResponse, chain)
		if termRes != nil {
			if compactRestored {
				termRes.CompactRestored = true
			}
			termRes.DenialProof = denialProof
			return *termRes
		}
		if cont {
			if apexCut {
				if nextNS, nextZone, ok := r.advanceApexZoneCut(ctx, queryQuestion.Name, nameservers, currentDomain, ecs, chain, depth, forceTCP, qname); ok {
					if dnsutil.Labels(dnsutil.Fqdn(nextZone)) == 1 {
						tldServers = nextNS
					}
					nameservers = nextNS
					currentDomain = nextZone
					continue
				}
				// The zone cut could not be established (NS query failed, no
				// NS records, or no reachable addresses). Force the full
				// QNAME for the next iteration so the walk leaves the
				// apexCut branch instead of re-issuing the same minimised
				// query until minimiseSteps exhausts.
				minimiseSteps = config.DefaultQnameMinimiseCount
			}
			continue
		}
		if termRes := r.checkLameDelegation(response, currentDomain, bestMatch, validated, poisonSeen, ecsResponse, chain); termRes != nil {
			if compactRestored {
				termRes.CompactRestored = true
			}
			termRes.DenialProof = denialProof
			return *termRes
		}

		// Update DNSSEC chain: extract DS from current delegation, prepare
		// for child zone verification in the next iteration.
		//
		// Delegation responses do not contain DNSKEY records — we must
		// explicitly query the current (parent) zone's nameservers for
		// its DNSKEY RRset before we can cryptographically verify the
		// child's DS RRSIGs.
		//
		// Save parent zone before updating — glue name validation uses
		// the parent zone (the zone that published the delegation),
		// not the delegated-to zone.
		//
		// RFC 1034 §5.3.3 step 3: a referral must name a zone strictly
		// closer to the answer.  An authority referring to a SHALLOWER
		// zone (misconfigured or hostile) resets the walk with no
		// progress guarantee — the referral machinery (DNSKEY prefetch,
		// DS verification, NS fan-out) would spin until the resolve
		// timeout.  Reject it outright; the equal-zone case is the lame
		// delegation handled just above.
		if !dnsutil.IsBelow(zdnsutil.Canonical(currentDomain), dnsutil.Fqdn(bestMatch)) {
			pool.DefaultMessage.Put(response)
			return QueryResult{
				Cacheable: true, Server: config.ProtoRecursive, ECS: ecsResponse,
				Err: fmt.Errorf("referral loop: %s referred to non-closer zone %s", currentDomain, bestMatch),
			}
		}
		parentDomain := currentDomain
		currentDomain = bestMatch

		// DNSSEC chain update and the next-level NS address resolution
		// are independent queries against the same (parent) servers —
		// run them concurrently instead of serially (DNSKEY fetch and
		// NS-name resolution each do their own walk).
		//
		// Exception: a referral WITHOUT DS records under enforcement needs an
		// authenticated no-DS proof — a network query to the parent.  That
		// proof is deferred to the background: the walk joins it right after
		// the next level's query returns, so it overlaps the child fan-out
		// instead of serializing when NS addresses resolve instantly from
		// glue/cache.  The DS-present path stays synchronous: it is CPU-only
		// (parent keys were fetched entering this zone) and its childDS feeds
		// the next level's DNSKEY prefetch.
		referralHasDS := len(dnssec.FindDS(response.Ns)) > 0 || len(dnssec.FindDS(response.Answer)) > 0
		var nsResult resolvedNSAddrs
		if !referralHasDS && r.dnssecEnforce && r.resolver.validator.Crypto != nil {
			nsDone := make(chan struct{})
			go func() {
				defer zdnsutil.HandlePanic("Resolve NS addresses")
				defer close(nsDone)
				nsResult = r.resolveNextNameservers(ctx, bestNSRecords, response, qname, parentDomain, depth, forceTCP)
			}()
			chainDone := make(chan struct{})
			go func() {
				defer zdnsutil.HandlePanic("DNSSEC chain update")
				defer close(chainDone)
				r.updateDNSSECChain(ctx, response, parentDomain, bestMatch, nameservers, chain)
			}()
			<-nsDone
			pendingChain = &pendingChainUpdate{
				done:     chainDone,
				response: response, // still read by the background update — Put after the join
				zone:     currentDomain,
				parent:   parentDomain,
				nsNames:  bestNSRecords,
				addrs:    nsResult.addrs,
				verdict:  verdict,
			}
		} else {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer zdnsutil.HandlePanic("DNSSEC chain update")
				defer wg.Done()
				r.updateDNSSECChain(ctx, response, parentDomain, bestMatch, nameservers, chain)
			}()
			go func() {
				defer zdnsutil.HandlePanic("Resolve NS addresses")
				defer wg.Done()
				nsResult = r.resolveNextNameservers(ctx, bestNSRecords, response, qname, parentDomain, depth, forceTCP)
			}()
			wg.Wait()
		}

		if len(nsResult.addrs) > 0 {
			if log.IsDebug() {
				log.Debugf("RECURSION: zone=%s, %d NS names -> %d addresses (source=%s): %v",
					currentDomain, len(bestNSRecords), len(nsResult.addrs), nsResult.source, nsResult.addrs)
			}
		}

		if pendingChain != nil {
			// The background chain update still reads response — ownership
			// moves to pendingChain (Put after the join).  The empty-address
			// failure is reported by the next iteration's query attempt after
			// the join, so the walk fails instead of stalling here.
			r.cacheGlueRecords(nsResult.glue)
			nameservers = nsResult.addrs
			if dnsutil.Labels(dnsutil.Fqdn(currentDomain)) == 1 {
				tldServers = nameservers
			}
			continue
		}

		if len(nsResult.addrs) == 0 {
			pool.DefaultMessage.Put(response)
			return QueryResult{Cacheable: true, Poisoned: poisonSeen, Err: fmt.Errorf("nameserver resolution failed for %s", bestMatch)}
		}

		r.cacheGlueRecords(nsResult.glue)
		r.storeDelegation(currentDomain, parentDomain, bestNSRecords, nsResult.addrs, chain, verdict)

		pool.DefaultMessage.Put(response)
		nameservers = nsResult.addrs
		// Save TLD servers after updating. Used for the
		// full-QNAME hijack probe at the authoritative step.
		if dnsutil.Labels(dnsutil.Fqdn(currentDomain)) == 1 {
			tldServers = nameservers
		}
	}
}

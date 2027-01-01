package resolver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"golang.org/x/sync/errgroup"
)

// dnssecFailureCapture carries a recursive walk's DNSSEC validation-failure
// identity out of the fan-out goroutine to the all-failed result builder.
// RFC 6840 §3.1: Resolver.Query's recordFailure keys the bad cache on
// (signer zone, key tag) — the fan-out drops failed recursive results, so
// the identity would never reach it without this per-query hand-off.
type dnssecFailureCapture struct {
	ede    uint16
	signer string
	keyTag uint16
}

// The actionable EDE extra texts for a forward validation failure.  A
// forwarding upstream that strips DNSSEC records (RFC 4035 §3.2.2 asked it
// with CD=1 and DO=1) surfaces as either symptom: the zone proved signed
// but the answer carried no signature (EDE 10, RFC 8914 §4.11), or the
// denial carried no proof (EDE 12, §4.13).  Naming the cause and the fix
// keeps an operator from reading the EDE as a resolver bug.
const (
	edeTextRRSIGsStripped = "upstream returned no RRSIGs — it likely strips DNSSEC records; use a DNSSEC-preserving upstream (RFC 4035 §3.2.2)"
	edeTextProofStripped  = "upstream returned no NSEC/NSEC3 proof — it likely strips DNSSEC records; use a DNSSEC-preserving upstream (RFC 4035 §3.2.2)"
)

// dnssecFailureText returns the actionable EDE extra text for a forward
// validation failure — empty when the code alone says it all.
// query completed sentinel: the WithCancelCause cancel reason on the normal
// exit path — a package-level value so the per-query defer allocates
// nothing (every query paid one errors.New here).
var errQueryCompleted = errors.New("query completed")

func dnssecFailureText(ede uint16) string {
	switch ede {
	case dns.ExtendedErrorRRSIGsMissing:
		return edeTextRRSIGsStripped
	case dns.ExtendedErrorNSECMissing:
		return edeTextProofStripped
	}
	return ""
}

func (r *Resolver) queryUpstream(ctx context.Context, question Question, ecs *edns.ECSOption, servers []*config.UpstreamServer) QueryResult {
	if len(servers) == 0 {
		return QueryResult{Err: errors.New("no upstream servers")}
	}

	// Per-query EDE capture — avoids cross-query data race on the resolver.
	var lastUpstreamEDE atomic.Pointer[dns.EDE]
	// Per-query capture of a recursive walk's DNSSEC failure identity (same
	// cross-goroutine pattern as lastUpstreamEDE; last writer wins).
	var dnssecFailure atomic.Pointer[dnssecFailureCapture]

	if log.IsDebug() {
		serverAddrs := make([]string, 0, len(servers))
		for _, s := range servers {
			proto := s.Protocol
			if proto == "" {
				proto = config.ProtoUDP
			}
			serverAddrs = append(serverAddrs, fmt.Sprintf("%s(%s)", s.Address, proto))
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: querying %d servers for %s: %v", len(servers), question.Name, serverAddrs)
		}
	}

	// Fallback upstreams race from t=0 but are only adopted after the
	// fallback timeout elapses without a usable primary result.  When
	// present, the fan-out runs under a detached context (primaryCtx) so
	// the primaries survive the adoption return and background-fill the
	// cache with the first late primary result.
	hasFallback := false
	for _, s := range servers {
		if s.Fallback {
			hasFallback = true
			break
		}
	}
	// After adoption the wait loop is gone but late primary senders still
	// deliver — size the buffer so their send never blocks.
	chanCap := 1
	if hasFallback {
		chanCap = len(servers)
	}
	resultChan := make(chan QueryResult, chanCap)
	var nxdomainResult atomic.Pointer[QueryResult]
	// nxdomainVotes counts primary NXDOMAIN responses — at most one vote per
	// server (each worker processes its queryResult exactly once; the
	// MQTYPE and ECS retries replace the result before processing and can
	// never produce a second NXDOMAIN), so DefaultNXDOMAINCorroborationVotes
	// needs distinct upstreams.  Reaching the threshold serves the collected
	// NXDOMAIN without burning the rest of the deferral window.
	var nxdomainVotes atomic.Int32
	// nxdomainCh wakes the wait loop on every NXDOMAIN vote — the first arms
	// the deferral window, a corroborating one serves immediately.
	nxdomainCh := make(chan struct{}, 1)
	queryCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(errQueryCompleted)

	fanoutParent := queryCtx
	var coord *fallbackCoord
	if hasFallback {
		primaryCtx, primaryCancel := context.WithCancelCause(ctx)
		coord = &fallbackCoord{
			fallbackReady: make(chan struct{}, 1),
			cancelPrimary: primaryCancel,
			question:      question,
			ecs:           ecs,
		}
		// Non-adoption returns (primary win, NXDOMAIN, all-failed) cancel
		// the detached primaries; after adoption the background fill owns
		// the cancel (fillCacheFromResult).
		defer func() {
			if !coord.adopted.Load() {
				primaryCancel(errors.New("query completed"))
			}
		}()
		fanoutParent = primaryCtx
	}

	g, groupCtx := errgroup.WithContext(fanoutParent)
	// No query cap: SetLimit made the launch loop block once the limit was
	// reached, delaying first-wins until a queued slot freed (a rate-limited
	// upstream — common for public resolvers under burst — held its slot for
	// the full query timeout while healthy peers queued).  First-wins is
	// served the instant any upstream answers; cancel() aborts the rest.

	var activeConnections atomic.Int32
	var cidrFilterRefused atomic.Bool
	// activePrimaries counts not-yet-exited primary (non-fallback) workers.
	// When it reaches zero no primary result can arrive anymore, so the
	// fallback adoption gate has nothing left to protect: primariesDone
	// wakes the wait loop to adopt the stash immediately instead of idling
	// out the rest of the fallback timeout (a dead primary plus a 30 ms
	// fallback would otherwise still cost the client the full gate).
	activePrimaries := make(chan struct{})
	var nPrimaries atomic.Int32
	finishPrimary := func() {
		if nPrimaries.Add(-1) == 0 {
			close(activePrimaries)
		}
	}

	// Hedged launch: primaries beyond the first wave hold the hedge delay.
	// firstWaveDone fires when every first-wave (unhedged) primary has
	// exited — a dead first wave starts the held wave immediately instead of
	// at the full delay.  nil without hedging: no worker selects it and the
	// close path never runs.
	//nolint:gosec // non-crypto random for server load balancing
	startIdx := rand.IntN(len(servers))
	hedgeDelays := r.planHedge(servers, startIdx)
	var firstWaveDone chan struct{}
	var nFirstWave atomic.Int32
	for _, d := range hedgeDelays {
		if d > 0 {
			firstWaveDone = make(chan struct{})
			break
		}
	}
	finishFirstWave := func() {
		if nFirstWave.Add(-1) == 0 {
			close(firstWaveDone)
		}
	}

	// Failure latch: a server in its cooldown is skipped when at least one
	// healthy primary remains — the primary set never goes fully dark (with
	// no healthy primary left, every server is retried so a latched fleet
	// heals instead of starving).  Computed once per fan-out: the skip
	// criterion is the same for every cooling server (a cooling server is
	// never the healthy primary itself).
	healthyPrimary := false
	for _, s := range servers {
		if !s.Fallback && !r.failLatch.cooling(s) {
			healthyPrimary = true
			break
		}
	}

	// One base query per connection class (plain vs secure), built once
	// before the fan-out: the EDNS options (ECS, padding) are identical for
	// every upstream of a class — per-server variation is only the RFC 10029
	// MQTYPE list, appended to each copy.  Sharing avoids N-1 wasted
	// ApplyToMessage + padding passes under a multi-upstream fan-out
	// (mirrors the recursive walk's baseMsg pattern).
	var needPlain, needSecure bool
	for _, s := range servers {
		if s.IsRecursive() {
			continue
		}
		if isSecureUpstream(s) {
			needSecure = true
		} else {
			needPlain = true
		}
	}
	validateForward := r.forwardDNSSECEnabled()
	var basePlain, baseSecure *dns.Msg
	if needPlain {
		basePlain = r.buildMsg(question, ecs, true, false)
		if validateForward {
			// RFC 6840 §5.9: set CD=1 when validating locally so upstreams
			// return full DNSSEC proofs (and non-validating caches such as
			// 223.5.5.5 preserve RRSIGs).
			basePlain.CheckingDisabled = true
		}
	}
	if needSecure {
		baseSecure = r.buildMsg(question, ecs, true, true)
		if validateForward {
			baseSecure.CheckingDisabled = true
		}
	}

	for i := range servers {
		srv := servers[(startIdx+i)%len(servers)]
		server := srv
		hedgeDelay := hedgeDelays[i]
		if r.failLatch.cooling(server) && healthyPrimary {
			if log.IsDebug() {
				log.Debugf("UPSTREAM: %s in failure cooldown — skipping (healthy primary available)", server.Address)
			}
			continue
		}
		firstWave := firstWaveDone != nil && !server.Fallback && hedgeDelay == 0
		if !server.Fallback {
			nPrimaries.Add(1)
			if firstWave {
				nFirstWave.Add(1)
			}
		}

		g.Go(func() error {
			defer zdnsutil.HandlePanic("UPSTREAM query")
			if !server.Fallback {
				defer finishPrimary()
				if firstWave {
					defer finishFirstWave()
				}
			}
			// Hedged launch: hold primaries beyond the first wave until the
			// delay elapses, the first wave fully exits (dead wave — fire
			// early), or the query completes.
			if hedgeDelay > 0 {
				timer := time.NewTimer(hedgeDelay)
				select {
				case <-timer.C:
				case <-firstWaveDone:
					timer.Stop()
				case <-groupCtx.Done():
					timer.Stop()
					return nil
				}
			}
			select {
			case <-groupCtx.Done():
				return nil
			default:
			}

			activeConnections.Add(1)
			defer activeConnections.Add(-1)

			// Fallback queries run under the request context so the
			// adoption return cancels them; primaries run under the fan-out
			// context (detached after adoption for the background fill).
			execCtx := groupCtx
			if server.Fallback {
				execCtx = queryCtx
			}

			switch {
			case server.IsRecursive():
				if handled := r.handleRecursiveQuery(execCtx, server, question, ecs, resultChan, cancel, &cidrFilterRefused, coord, &dnssecFailure); handled {
					return nil
				}

			default:
				// TCP/TLS/other: encrypted or single-response —
				// no hijacking possible, first-wins is fine.
				base := basePlain
				if isSecureUpstream(server) {
					base = baseSecure
				}
				msg := pool.DefaultMessage.Get()
				// Copy the shared base (the pooled msg starts nil, so each
				// copy owns its Question/Pseudo backing arrays — no shared
				// array between workers).
				if len(base.Question) > 0 {
					msg.Question = append(msg.Question, base.Question[0])
				}
				msg.RecursionDesired = base.RecursionDesired
				msg.CheckingDisabled = base.CheckingDisabled
				msg.Security = base.Security
				msg.CompactAnswers = base.CompactAnswers
				msg.UDPSize = base.UDPSize
				msg.Pseudo = append(msg.Pseudo, base.Pseudo...)
				edns.AttachAlgoSignal(msg, algorithmSignal(r.forwardDNSSECEnabled(), question.Algo))
				// RFC 10029: attach the configured list minus the primary
				// QTYPE.  Client MQTYPE-Query options are never forwarded —
				// the server-side MQTYPE middleware merges locally.
				attachMQType(msg, server.MQType, question.Qtype)
				queryResult := r.queryClient.ExecuteQuery(execCtx, msg, server)
				// RFC 10029 fallback, mirroring the recursive walk
				// (nameserver.go): an upstream that drops, times out or
				// refuses MQTYPE-Query queries — observed in the wild with
				// CN public resolvers returning SERVFAIL for the unknown
				// EDNS option — answers the optionless retry.  "operation
				// was canceled" is a normal first-success race, not a
				// failure.  The retry is parented on the request ctx with a
				// fresh budget: neither an exhausted execCtx nor the fan-out
				// cancel (first win / adoption return) can block or abort
				// it, while a client disconnect on the request still
				// propagates and stops the re-query (previously
				// WithoutCancel(ctx) cut every cancel chain, so each
				// in-flight MQQUERY worker re-queried its upstream for the
				// full budget after the client hung up).
				if hasMQQUERY(msg.Pseudo) &&
					!errors.Is(queryResult.Error, context.Canceled) &&
					(queryResult.Error != nil || mqResponseInvalid(queryResult.Response) || (queryResult.Response != nil &&
						queryResult.Response.Rcode != dns.RcodeSuccess && queryResult.Response.Rcode != dns.RcodeNameError)) {
					if queryResult.Response != nil {
						pool.DefaultMessage.Put(queryResult.Response)
					}
					msg.Pseudo = removeMQQUERY(msg.Pseudo)
					retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultMQTypeResolveTimeout)
					queryResult = r.queryClient.ExecuteQuery(retryCtx, msg, server)
					retryCancel()
				}
				// RFC 7871 §7.1.3: a REFUSED response to an ECS-bearing query
				// is retried without ECS — the upstream may reject the option
				// itself, and the optionless retry distinguishes that from a
				// plain "not responsible for the name" refusal.  Same fresh
				// request-ctx budget as the MQTYPE fallback above: an
				// exhausted or fan-out-cancelled execCtx must not block the
				// retry, while a client disconnect still propagates.
				if queryResult.Response != nil &&
					queryResult.Response.Rcode == dns.RcodeRefused &&
					hasSUBNET(msg.Pseudo) {
					pool.DefaultMessage.Put(queryResult.Response)
					msg.Pseudo = removeSUBNET(msg.Pseudo)
					if log.IsDebug() {
						log.Debugf("UPSTREAM: %s REFUSED with ECS for %s %s — retrying without ECS (RFC 7871 §7.1.3)", server.Address, question.Name, dns.TypeToString[question.Qtype])
					}
					retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultDNSQueryTimeout)
					queryResult = r.queryClient.ExecuteQuery(retryCtx, msg, server)
					retryCancel()
				}
				pool.DefaultMessage.Put(msg)

				// Per-server failure latch: a cancellation is a first-win
				// race loss (the winner's cancel aborts the stragglers), not
				// a server failure — the cooldown must not latch on it.
				if queryResult.Error == nil {
					r.failLatch.recordSuccess(server)
				} else if !errors.Is(queryResult.Error, context.Canceled) {
					r.failLatch.recordFailure(server)
				}

				if queryResult.Error == nil && queryResult.Response != nil {
					if handled := r.processUpstreamResponse(execCtx, queryResult, server, question, ecs, resultChan, &nxdomainResult, &nxdomainVotes, nxdomainCh, &activeConnections, cancel, groupCtx, &cidrFilterRefused, &lastUpstreamEDE, coord, &dnssecFailure); handled {
						return nil
					}
				}
			}
			return nil
		})
	}

	go func() {
		defer zdnsutil.HandlePanic("UPSTREAM errgroup wait")
		_ = g.Wait() // _ = error: upstream fan-out errors surface per-query via resultChan; group errors are best-effort
		// Sweep the primary cancel: after adoption the detached primaries are
		// owned by the first late primary's background fill — but when every
		// worker exited without delivering a fillable result (all-failure
		// adoption against a dead primary), nobody else owns cancelPrimary
		// and the context would leak per query.  All workers have exited by
		// now, so no fill can still be in flight; CancelCauseFunc is
		// idempotent, an already-fired cancel is a no-op.
		if coord != nil && coord.adopted.Load() {
			coord.cancelPrimary(errors.New("fan-out complete"))
		}
		// basePlain/baseSecure are read by every worker (including stragglers
		// still winding down) — return them here, after g.Wait, so no worker
		// reads a pooled message that was already zeroed or reused (mirrors
		// the recursive walk's baseMsg lifecycle).
		if basePlain != nil {
			pool.DefaultMessage.Put(basePlain)
		}
		if baseSecure != nil {
			pool.DefaultMessage.Put(baseSecure)
		}
		if cidrFilterRefused.Load() {
			select {
			case resultChan <- QueryResult{Err: ErrCIDRFilterRefused}:
			default:
			}
		}
		close(resultChan)
	}()

	// First-wins: wait for the first successful result from any upstream.
	// The first collected NXDOMAIN arms a bounded deferral window
	// (DefaultNXDOMAINDeferralWindow) so a real NOERROR can still race a
	// possibly injected NXDOMAIN; a corroborating second vote serves the
	// NXDOMAIN immediately instead of burning the rest of the window.  A
	// lone vote with the other upstreams still silent pays the full window —
	// the injected-NXDOMAIN shape.  Without any window an all-NXDOMAIN
	// fan-out would still be bounded by first-vote, not slowest-upstream.
	var deferralWindow nxdomainWindow
	defer func() {
		deferralWindow.stop()
	}()
	// Fallback adoption gate: until the timer fires, fallback results only
	// accumulate in the stash (the fallbackReady case is a no-op); once it
	// fires, tryAdopt serves any pending primary first, then the stash.
	var fallbackTimer *time.Timer
	var fallbackCh <-chan time.Time
	var fallbackReadyCh <-chan struct{}
	// primariesDoneCh is nil without fallbacks — a nil channel blocks
	// forever, disabling the early-adoption case.
	var primariesDoneCh <-chan struct{}
	fallbackFired := false
	if coord != nil {
		fallbackTimeout := r.fallbackTimeout
		if fallbackTimeout <= 0 {
			fallbackTimeout = config.DefaultFallbackTimeout
		}
		fallbackTimer = time.NewTimer(fallbackTimeout)
		fallbackCh = fallbackTimer.C
		fallbackReadyCh = coord.fallbackReady
		primariesDoneCh = activePrimaries
		defer fallbackTimer.Stop()
	}
waitLoop:
	for {
		select {
		case res, ok := <-resultChan:
			if ok {
				if errors.Is(res.Err, ErrCIDRFilterRefused) {
					return QueryResult{Err: ErrCIDRFilterRefused}
				}
				if res.Server != "" {
					return res
				}
				continue
			}
			break waitLoop
		case <-fallbackCh:
			fallbackFired = true
			if res, done := coord.tryAdopt(resultChan, &nxdomainResult); done {
				return res
			}
			// Timer fired before any fallback result landed — phase 2:
			// keep racing; the fallbackReady case re-checks on arrival and
			// primary results keep winning through the cases above.
		case <-primariesDoneCh:
			// Every primary exited without delivering a usable result —
			// no primary answer can arrive anymore, so the gate has
			// nothing left to protect.  Same semantics as the timer
			// firing, just earlier.  One-shot: nil the channel so the
			// perpetually-ready closed channel cannot spin the loop while
			// waiting for the fallback answer.
			primariesDoneCh = nil
			fallbackFired = true
			if res, done := coord.tryAdopt(resultChan, &nxdomainResult); done {
				return res
			}
		case <-fallbackReadyCh:
			if fallbackFired {
				if res, done := coord.tryAdopt(resultChan, &nxdomainResult); done {
					return res
				}
			}
		case <-nxdomainCh:
			if immediateNXDOMAIN() || nxdomainVotes.Load() >= config.DefaultNXDOMAINCorroborationVotes {
				// Zero window, or a corroborating vote: serve the collected
				// NXDOMAIN immediately (mirrors the recursive walk's fast
				// path, queryNameserversConcurrent).  Same drain as the
				// deferred path below: a NOERROR winner can enter the
				// buffered channel concurrently with this arm, and the
				// successful answer outranks the NXDOMAIN.
				select {
				case res, ok := <-resultChan:
					if ok {
						if errors.Is(res.Err, ErrCIDRFilterRefused) {
							return QueryResult{Err: ErrCIDRFilterRefused}
						}
						if res.Server != "" {
							return res
						}
					}
				default:
				}
				if nx := nxdomainResult.Load(); nx != nil && nx.Server != "" {
					return *nx
				}
				continue
			}
			deferralWindow.arm()
		case <-deferralWindow.expiry():
			// A NOERROR winner may have landed concurrently with the
			// deferral firing — serve it first (mirrors the recursive
			// walk's winner drain).
			select {
			case res, ok := <-resultChan:
				if ok {
					if errors.Is(res.Err, ErrCIDRFilterRefused) {
						return QueryResult{Err: ErrCIDRFilterRefused}
					}
					if res.Server != "" {
						return res
					}
				}
			default:
			}
			if nx := nxdomainResult.Load(); nx != nil && nx.Server != "" {
				return *nx
			}
			continue
		case <-queryCtx.Done():
			// When processUpstreamResponse cancels queryCtx after sending
			// a result to resultChan, the select can pick either branch.
			// Drain any pending result from the buffered channel before
			// falling back to the timeout/error path.
			select {
			case res, ok := <-resultChan:
				if ok {
					if errors.Is(res.Err, ErrCIDRFilterRefused) {
						return QueryResult{Err: ErrCIDRFilterRefused}
					}
					if res.Server != "" {
						return res
					}
				}
			default:
			}
			// Check for captured EDE codes here too so they are
			// not lost to a "context canceled" error.
			if opt := lastUpstreamEDE.Load(); opt != nil {
				return QueryResult{Err: dnssecEDEError(uint64(opt.InfoCode)), UpstreamEDE: opt}
			}
			if captured := dnssecFailure.Load(); captured != nil && captured.ede != 0 {
				return QueryResult{
					Err: &DNSSECError{
						EDECode: captured.ede,
						Message: fmt.Sprintf("DNSSEC validation failed for %s (%s)", question.Name, dns.ExtendedErrorToString[captured.ede]),
					},
					DNSSECEDE:     captured.ede,
					DNSSECEDEText: dnssecFailureText(captured.ede),
					DNSSECSigner:  captured.signer,
					DNSSECKeyTag:  captured.keyTag,
				}
			}
			return QueryResult{Err: queryCtx.Err()}
		}
	}

	// All upstreams finished without a first-win: NXDOMAIN fallback (the
	// deferral may have been bypassed), then a stashed fallback answer
	// (it may have landed as the fan-out closed — the closed-channel case
	// can win the select race against fallbackReady), then EDE, then failure.
	if nxRes := nxdomainResult.Load(); nxRes != nil && nxRes.Server != "" {
		return *nxRes
	}
	if coord != nil {
		if fb := coord.fallbackResult.Load(); fb != nil {
			coord.adopted.Store(true)
			return *fb
		}
	}
	// RFC 6840 §3.1: a DNSSEC validation failure identity (recursive or
	// enforced forward) rides the all-failed result so recordFailure keys the
	// bad cache by (zone, key).
	captured := dnssecFailure.Load()
	// Propagate any EDE code captured from upstream SERVFAIL.
	if opt := lastUpstreamEDE.Load(); opt != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: all %d servers failed for %s, propagating EDE %d (RFC 8914)", len(servers), question.Name, opt.InfoCode)
		}
		qr := QueryResult{Err: dnssecEDEError(uint64(opt.InfoCode)), UpstreamEDE: opt}
		if captured != nil {
			qr.DNSSECEDE, qr.DNSSECSigner, qr.DNSSECKeyTag = captured.ede, captured.signer, captured.keyTag
			qr.DNSSECEDEText = dnssecFailureText(captured.ede)
		}
		return qr
	}
	if captured != nil && captured.ede != 0 {
		if log.IsDebug() {
			log.Debugf("SECURITY: all %d servers failed DNSSEC validation for %s (ede=%d)", len(servers), question.Name, captured.ede)
		}
		return QueryResult{
			Err: &DNSSECError{
				EDECode: captured.ede,
				Message: fmt.Sprintf("DNSSEC validation failed for %s (%s)", question.Name, dns.ExtendedErrorToString[captured.ede]),
			},
			DNSSECEDE:     captured.ede,
			DNSSECEDEText: dnssecFailureText(captured.ede),
			DNSSECSigner:  captured.signer,
			DNSSECKeyTag:  captured.keyTag,
		}
	}
	if log.IsDebug() {
		log.Debugf("UPSTREAM: all %d servers failed for %s", len(servers), question.Name)
	}
	return QueryResult{Err: errors.New("all upstream queries failed")}
}

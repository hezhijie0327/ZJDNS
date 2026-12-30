// Concurrent nameserver querying: the authority race (latency-ranked
// first-six widening to all after the window), per-server workers with
// defense verdicts, and the NS-address resolution fan-out.

package resolver

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/defense"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/sync/errgroup"
)

// nsResponse is one response adopted by the NS fan-out.
type nsResponse struct {
	msg *dns.Msg
}

// withEarlierTimeout derives a timeout context only when it tightens the
// parent's deadline.  Nested walk levels already carry tighter budgets
// (fan-out → flight → walk), and the redundant cancelCtx+timer per level
// is pure allocation overhead.  The returned cancel is a no-op when no
// derivation happened — the parent's deadline applies unchanged.
func withEarlierTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func (r *Recursive) queryNameserversConcurrent(ctx context.Context, nameservers []string, question Question, ecs *edns.ECSOption, forceTCP bool, currentDomain string, detector PoisonDetector, narrow bool) (*dns.Msg, defense.Verdict, error) {
	if len(nameservers) == 0 {
		return nil, defense.VerdictClean, errors.New("no nameservers")
	}

	// Drop the address family this host cannot reach (probed once at
	// startup): a 26-address root batch carrying 13 instant-failing IPv6
	// addresses churned the UDP pool (dial + evict per address) and doubled
	// the per-query error log noise.  Ordering (latency-sorted) is kept.
	nameservers = filterByFamily(nameservers, r.addressFamily)
	if len(nameservers) == 0 {
		return nil, defense.VerdictClean, errors.New("no nameservers")
	}

	deadlineCtx, deadlineCancel := withEarlierTimeout(ctx, config.DefaultRecursiveQueryTimeout)
	defer deadlineCancel()
	queryCtx, cancel := context.WithCancel(deadlineCtx)
	defer cancel()

	resultChan := make(chan nsResponse, 1)
	g, queryCtx := errgroup.WithContext(queryCtx)
	// Batched racing: the latency-ranked first DefaultFanoutFirstBatch
	// authorities launch at t=0 and the rest widen in after
	// DefaultFanoutWidenDelay without a winner.  Widening is timer-driven
	// rather than a hard cap (errgroup SetLimit / semaphore), so slow batch
	// members never hold slots the rest queue behind and the first
	// responder almost always lands in the batch (authorities answer in
	// tens of ms).  Exactly ONE widen goroutine runs per level — a burst
	// of unique qnames does not multiply goroutines/context/timers per
	// authority; the widen goroutine runs INSIDE the errgroup so g.Wait()
	// cannot race a late g.Go against the pooled baseMsg return.  The win
	// path's cancel() aborts the batch, the pending widen and the
	// stragglers.

	var poisonRejected atomic.Bool
	// nxdomainMsg holds the first collected NXDOMAIN (secondary result —
	// served only when no NOERROR wins the race or the deferral window
	// expires).
	var nxdomainMsg atomic.Pointer[nsResponse]
	// nxdomainCh wakes the wait loop on the first NXDOMAIN collection so the
	// deferral window starts from the earliest possible instant.
	nxdomainCh := make(chan struct{}, 1)
	normalizedQname := dnsutil.Canonical(question.Name)

	baseMsg := r.resolver.buildMsg(question, ecs, false, false)
	baseMsg.UDPSize = pool.RecursiveUDPBufferSize
	// RFC 6840 §5.9: recursive resolution validates independently.
	baseMsg.CheckingDisabled = true
	// The walk validates unconditionally (isValidWithDNSSEC runs on every
	// level) — the §4.2.1 union key is "validation runs here", always true
	// for the walk.
	edns.AttachAlgoSignal(baseMsg, algorithmSignal(true, question.Algo))
	// RFC 10029: bundle the configured types (minus the primary QTYPE).
	attachMQType(baseMsg, r.mqtype, question.Qtype)
	// Per-server UpstreamServer structs share one backing array per launch
	// group: the guards/protocol are identical across servers, only Address
	// varies.  The array is sized to the group actually launched — the widen group
	// allocates its own only when it fires (the first win usually lands
	// inside the first batch and widening never happens).
	fillServer := func(srvs []config.UpstreamServer, i int, addr string) *config.UpstreamServer {
		protocol := config.ProtoUDP
		if forceTCP {
			protocol = config.ProtoTCP
		}
		server := &srvs[i]
		server.Address = addr
		server.Protocol = protocol
		server.Proxy = r.resolver.recursiveProxyURL
		if r.spoofguard && protocol == config.ProtoUDP {
			server.Defense = append(server.Defense, config.DefenseSpoofguard)
		}
		if r.splitguard {
			// Attached on UDP queries too: when the UDP line's fallback
			// middleware upgrades to TCP (TC, timeout, or ambiguous
			// collect), it clones Server with Protocol=tcp and must
			// inherit splitguard.
			server.Defense = append(server.Defense, config.DefenseSplitguard)
		}
		if r.hopguard && protocol == config.ProtoUDP {
			server.Defense = append(server.Defense, config.DefenseHopguard)
		}
		if r.capsguard {
			server.Defense = append(server.Defense, config.DefenseCapsguard) // protocol-agnostic (DNS 0x20 echo check)
		}
		return server
	}
	launchNS := func(server *config.UpstreamServer) {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("Query nameserver")

			select {
			case <-queryCtx.Done():
				return nil
			default:
			}

			// Global in-flight cap: last-line guard against query
			// amplification (delegation loops with unreachable authorities).
			// Over the cap the level fails fast — dropping this query is
			// cheaper than letting another unreachable-authority timeout
			// join the storm.
			if r.inFlightQueries.Add(1) > config.DefaultMaxRecursiveInflightQueries {
				r.inFlightQueries.Add(-1)
				if log.IsDebug() {
					log.Debugf("RECURSION: in-flight query cap (%d) reached — skipping %s for %s", config.DefaultMaxRecursiveInflightQueries, server.Address, question.Name)
				}
				return nil
			}
			defer r.inFlightQueries.Add(-1)

			msg := pool.DefaultMessage.Get()
			defer pool.DefaultMessage.Put(msg)
			if len(baseMsg.Question) > 0 {
				msg.Question = append(msg.Question, baseMsg.Question[0])
			}
			msg.RecursionDesired = baseMsg.RecursionDesired
			msg.CheckingDisabled = baseMsg.CheckingDisabled
			msg.Security = baseMsg.Security
			msg.CompactAnswers = baseMsg.CompactAnswers
			msg.UDPSize = baseMsg.UDPSize
			// EDNS(0) options (ECS SUBNET, cookie, padding) live in Pseudo in
			// this fork — without this copy the caller's explicit ECS never
			// reached the authoritative servers (geo-aware resolution broke).
			msg.Pseudo = append(msg.Pseudo, baseMsg.Pseudo...)
			// ExecuteQuery reads msg via Pack()/Data — caller retains ownership.
			// No per-NS sub-context: ExecuteQuery applies its own timeout, and
			// queryCtx already carries the 9s deadline — a nested WithTimeout
			// duplicated the timer and context per NS (a dominant allocation
			// under full guards, where every recursion level fans out here).
			result := r.resolver.queryClient.ExecuteQuery(queryCtx, msg, server)
			// RFC 10029 fallback: a query carrying MQTYPE-Query can be
			// dropped (timeout), interfered with, refused, or answered with
			// any failure rcode by authorities that do not implement the
			// option (observed: Tencent NS refusing MQTYPE-Query queries in
			// some deployments).  Retry once without the option whenever the
			// query did not succeed (NOERROR or NXDOMAIN); the merge benefit
			// is lost but resolution must not fail because of it.
			// RFC 10029 §3.5: an invalid MQTYPE-Response (duplicated
			// option/QTx) makes the answer invalid — discarded and retried
			// optionless below with the failure rcodes.
			// Fallback for genuinely failed queries: "operation was
			// canceled" is a normal first-success race (skip — the walk
			// already has a winner), but timeouts and fast failures
			// (REFUSED, socket closed) are real — an authority that drops
			// MQTYPE-Query queries answers the optionless retry.  The retry
			// uses an independent context so an exhausted queryCtx does not
			// block it.
			if hasMQQUERY(msg.Pseudo) &&
				!errors.Is(result.Error, context.Canceled) &&
				(result.Error != nil || mqResponseInvalid(result.Response) || (result.Response != nil &&
					result.Response.Rcode != dns.RcodeSuccess && result.Response.Rcode != dns.RcodeNameError)) {
				if result.Response != nil {
					pool.DefaultMessage.Put(result.Response)
				}
				msg.Pseudo = removeMQQUERY(msg.Pseudo)
				// Retry context parented on the ROOT ctx with a fresh
				// budget: neither an exhausted queryCtx nor the level's own
				// cancel (first NOERROR) can block or abort the fallback,
				// while a client disconnect on the root still propagates
				// and stops the re-query (previously WithoutCancel(queryCtx)
				// cut every cancel chain, so each in-flight MQQUERY worker
				// re-queried authorities for its full 3s budget after the
				// client hung up — WithoutCancel detaches from the root too).
				retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultMQTypeResolveTimeout)
				result = r.resolver.queryClient.ExecuteQuery(retryCtx, msg, server)
				retryCancel()
			}
			// RFC 7871 §7.3: a REFUSED response from an authority to an
			// ECS-bearing query is retried without ECS — REFUSED is the
			// common convention for "not responsible for the name", and the
			// optionless retry distinguishes an ECS-rejecting authority from
			// a plain zone-cut refusal.  Same root-ctx budget as the MQTYPE
			// fallback above.
			if result.Response != nil &&
				result.Response.Rcode == dns.RcodeRefused &&
				hasSUBNET(msg.Pseudo) {
				if log.IsDebug() {
					log.Debugf("RECURSION: ns=%s REFUSED with ECS for %s %s — retrying without ECS (RFC 7871 §7.3)", server.Address, question.Name, dns.TypeToString[question.Qtype])
				}
				pool.DefaultMessage.Put(result.Response)
				msg.Pseudo = removeSUBNET(msg.Pseudo)
				retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultDNSQueryTimeout)
				result = r.resolver.queryClient.ExecuteQuery(retryCtx, msg, server)
				retryCancel()
			}
			if result.Error == nil && result.Response != nil {
				// RFC 5452 §9.1: reject responses that do not echo the query's
				// question — a replayed signed response for a different name
				// in the same zone would otherwise validate and poison the
				// cache.
				if !responseEchoesQuestion(result.Response, question) {
					if log.IsDebug() {
						log.Debugf("RECURSION: ns=%s question echo mismatch for %s %s", server.Address, question.Name, dns.TypeToString[question.Qtype])
					}
					pool.DefaultMessage.Put(result.Response)
					return nil
				}
				rcode := result.Response.Rcode

				if rcode == dns.RcodeNameError && len(result.Response.Answer) > 0 && !result.Response.Authoritative {
					// RFC 6604 §1: NXDOMAIN may include CNAME/DNAME records
					// when the original query name is an alias whose target
					// does not exist. Only reject when non-alias answer records
					// are present — those indicate data injection.
					//
					// Note: this check only triggers when the AA flag is absent.
					// GFW-injected responses can carry fake AA=1, so this gate
					// alone is insufficient. NXDOMAIN deferral (below) provides
					// the primary defence: fake NXDOMAIN never wins the race
					// against a real NOERROR response.
					hasNonAlias := false
					for _, rr := range result.Response.Answer {
						switch rr.(type) {
						case *dns.CNAME, *dns.DNAME:
						default:
							hasNonAlias = true
						}
					}
					if hasNonAlias {
						if log.IsDebug() {
							log.Debugf("RECURSION: rejecting malformed NXDOMAIN+answer — poison from %s", server.Address)
						}
						poisonRejected.Store(true)
						pool.DefaultMessage.Put(result.Response)
						return nil
					}
				}
				if rcode == dns.RcodeSuccess {
					// Reject truncated responses: a TC bit over TCP means
					// the authoritative server could not deliver a complete
					// answer even over a stream transport (RFC 1035 §4.2.2).
					if result.Response.Truncated {
						if log.IsDebug() {
							log.Debugf("RECURSION: ns=%s truncated response for %s %s — skipping", server.Address, question.Name, dns.TypeToString[question.Qtype])
						}
						pool.DefaultMessage.Put(result.Response)
						return nil
					}
					if r.poisonguard && server.Protocol == config.ProtoUDP {
						// UDP-only heuristic: GFW injection is spoofed UDP
						// datagrams; a response that arrived over TCP passed
						// the handshake + sequence checks and cannot be
						// injected this way (that is why detection forces
						// TCP).  Judging TCP responses only produced false
						// positives (e.g. the .cn registry authoritatively
						// answers A for cnnic.cn).
						v := detector.Validate(currentDomain, normalizedQname, result.Response)
						if v == defense.VerdictPoisoned {
							if log.IsDebug() {
								log.Debugf("RECURSION: rejecting poisoned response from %s", server.Address)
							}
							poisonRejected.Store(true)
							pool.DefaultMessage.Put(result.Response)
							return nil
						}
					}

					// A response already in hand is delivered first: on a
					// canceled queryCtx both cases are ready and Go picks
					// uniformly — the priority send makes the late-winner
					// drain deterministic (the buffer is empty unless a
					// winner is already pending, in which case the second
					// select parks on queryCtx.Done).
					select {
					case resultChan <- nsResponse{msg: result.Response}:
						cancel()
						return nil
					default:
					}
					select {
					case resultChan <- nsResponse{msg: result.Response}:
						cancel()
						return nil
					case <-queryCtx.Done():
						pool.DefaultMessage.Put(result.Response)
						return queryCtx.Err()
					}
				}

				if rcode == dns.RcodeNameError {
					// NXDOMAIN is accepted as the level's answer once
					// collected (first-wins; GFW pollution is A/AAAA
					// injection and packet drops, not NXDOMAIN).  It is
					// stored via CAS so the first one wins, and the wait
					// loop below serves it immediately or after the
					// optional deferral window.
					if r.poisonguard && server.Protocol == config.ProtoUDP {
						// UDP-only heuristic — see the NOERROR branch.
						v := detector.Validate(currentDomain, normalizedQname, result.Response)
						if v == defense.VerdictPoisoned {
							if log.IsDebug() {
								log.Debugf("RECURSION: rejecting poisoned response from %s", server.Address)
							}
							poisonRejected.Store(true)
							pool.DefaultMessage.Put(result.Response)
							return nil
						}
					}

					nxReply0 := &nsResponse{msg: result.Response}
					if !nxdomainMsg.CompareAndSwap(nil, nxReply0) {
						pool.DefaultMessage.Put(result.Response)
					} else {
						// First NXDOMAIN collected — arm the deferral window
						// in the wait loop below.
						select {
						case nxdomainCh <- struct{}{}:
						default:
						}
					}
					return nil
				}

				if rcode == dns.RcodeFormatError {
					pool.DefaultMessage.Put(result.Response)
					r.retryWithoutEDNS(queryCtx, resultChan, cancel, server, question, detector, currentDomain, normalizedQname, &poisonRejected)
					return nil
				}

				if log.IsDebug() {
					log.Debugf("RECURSION: ns=%s rcode=%s for %s %s", server.Address, dns.RcodeToString[rcode], question.Name, dns.TypeToString[question.Qtype])
				}
				pool.DefaultMessage.Put(result.Response)
			} else if result.Error != nil {
				if log.IsDebug() {
					log.Debugf("RECURSION: ns=%s query failed: %v for %s %s", server.Address, result.Error, question.Name, dns.TypeToString[question.Qtype])
				}
			}
			return nil
		})
	}

	// t=0: race the first batch; widen to every remaining authority after the
	// delay without a winner.  The widen worker runs in the same errgroup —
	// g.Wait() covers its late g.Go launches, so the pooled baseMsg is never
	// returned while a widened worker still reads it, and a first-win
	// cancel() aborts the widen before it fires.
	//
	// Infrastructure walks (NS-address resolution — narrow) race a smaller
	// first batch and widen much later: against root/TLD server sets the
	// data-query delay fired constantly, but widening
	// never at all let a blackholed latency-ranked first batch pin the level
	// to its full DefaultRecursiveQueryTimeout.  The longer infra delay only
	// fires when the whole first batch has been silent — and a first-batch
	// win still cancels it before the timer.
	firstBatch := config.DefaultFanoutFirstBatch
	widenDelay := config.DefaultFanoutWidenDelay
	if narrow {
		firstBatch = config.DefaultInfraFanoutFirstBatch
		widenDelay = config.DefaultInfraFanoutWidenDelay
	}
	batchSize := min(len(nameservers), firstBatch)
	batch := make([]config.UpstreamServer, batchSize)
	for i, ns := range nameservers[:batchSize] {
		launchNS(fillServer(batch, i, ns))
	}
	if len(nameservers) > firstBatch {
		rest := nameservers[firstBatch:]
		g.Go(func() error {
			defer zdnsutil.HandlePanic("Fan-out widen")
			t := time.NewTimer(widenDelay)
			defer t.Stop()
			select {
			case <-t.C:
				widen := make([]config.UpstreamServer, len(rest))
				for i, ns := range rest {
					launchNS(fillServer(widen, i, ns))
				}
			case <-queryCtx.Done():
			}
			return nil
		})
	}

	// Wait for first successful response, or until all goroutines complete.
	// This ensures every nameserver gets a fair chance — when some
	// addresses fail instantly (e.g. IPv6 unreachable on an IPv4-only host),
	// we don't prematurely time out before the remaining addresses have been
	// tried. With spoofguard, goroutines internally collect for up to 500ms
	// before sending a result, so the errgroup naturally accounts for that.
	errgroupDone := make(chan struct{})
	go func() {
		defer zdnsutil.HandlePanic("Query nameservers wait")
		defer close(errgroupDone)
		if err := g.Wait(); err != nil {
			if log.IsDebug() {
				log.Debugf("RECURSION: NS query errgroup: %v", err)
			}
		}
		// baseMsg is read by every worker (including stragglers still
		// winding down after the caller returned early on the first
		// response) — returning it here, after g.Wait, guarantees no
		// worker reads a pooled message that was already zeroed or
		// reused by another query.
		pool.DefaultMessage.Put(baseMsg)
	}()

	verdict := defense.VerdictClean

	// serveWinner handles a NOERROR race winner: returns the collected
	// NXDOMAIN (if any) to the pool, carries the poison verdict, and drains
	// orphan responses that slipped into the buffer between the winner's
	// send and cancel() propagation.
	serveWinner := func(won nsResponse) (*dns.Msg, defense.Verdict, error) {
		var returnedNX *nsResponse
		if nx := nxdomainMsg.Load(); nx != nil {
			pool.DefaultMessage.Put(nx.msg)
			returnedNX = nx
		}
		if poisonRejected.Load() {
			verdict = defense.VerdictPoisoned
		}
		for {
			select {
			case m := <-resultChan:
				pool.DefaultMessage.Put(m.msg)
			default:
				// A straggler may have won the nxdomainMsg CAS after the load
				// above — re-check and return it to the pool, or a late
				// NXDOMAIN would strand its pooled message (a fresh pointer
				// only: the returned one must not go back twice).
				if nx := nxdomainMsg.Load(); nx != nil && nx != returnedNX {
					pool.DefaultMessage.Put(nx.msg)
				}
				return won.msg, verdict, nil
			}
		}
	}

	// NXDOMAIN handling: the first collected NXDOMAIN is accepted — GFW's
	// A/AAAA-injection pollution does not include NXDOMAIN, so there is no
	// injected-NXDOMAIN race to defer for.  A bounded deferral window is kept
	// as an optional knob for misconfigured/stale authorities that answer
	// NXDOMAIN before healthy peers return the real NOERROR: raising
	// DefaultNXDOMAINDeferralWindow re-arms that race at the cost of a fixed
	// delay per all-NXDOMAIN level.  The default (DefaultNXDOMAINDeferralWindow,
	// 150ms) serves the first NXDOMAIN once that window elapses — the level
	// does not wait for the SLOWEST nameserver to
	// complete (a rate-limited or packet-lossy server would otherwise stretch
	// every all-NXDOMAIN level to its full tail — measured 41ms→382ms on a
	// 15-server batch).  The poisonguard verdict + TCP fallback still gate
	// poisoned responses.
	var deferralWindow nxdomainWindow
	// The timer is created lazily inside the loop; stop it from function
	// scope so a pending window never outlives the query (Stop on an
	// already-fired timer is a no-op).
	defer func() {
		deferralWindow.stop()
	}()
	// waitErr carries a ctx cancellation that broke the wait loop — it must
	// surface as the caller's cancellation, not as an authority failure.
	var waitErr error
	// groupDone marks the errgroupDone exit (no worker remains); the
	// ctx.Done exit still has live workers unwinding.
	groupDone := false
waitLoop:
	for {
		select {
		case won := <-resultChan:
			return serveWinner(won)
		case <-nxdomainCh:
			if immediateNXDOMAIN() {
				// Zero window: serve the collected NXDOMAIN immediately —
				// no per-level timer churn (the channel only fires after a
				// successful NXDOMAIN store).  Same drain as the deferred
				// path below: a NOERROR winner can enter the buffered
				// channel concurrently with this arm, and the successful
				// answer outranks the NXDOMAIN.
				nx := nxdomainMsg.Load()
				select {
				case won := <-resultChan:
					pool.DefaultMessage.Put(nx.msg)
					if poisonRejected.Load() {
						verdict = defense.VerdictPoisoned
					}
					return won.msg, verdict, nil
				default:
				}
				if poisonRejected.Load() {
					verdict = defense.VerdictPoisoned
				}
				return nx.msg, verdict, nil
			}
			deferralWindow.arm()
		case <-deferralWindow.expiry():
			nx := nxdomainMsg.Load()
			if nx == nil { // unreachable: the channel only fires after a store
				return nil, verdict, errors.New("no successful response")
			}
			// Mirror serveWinner's drain: a NOERROR winner can enter the
			// buffered channel concurrently with this timer fire, and the
			// successful answer outranks the deferred NXDOMAIN.
			select {
			case won := <-resultChan:
				pool.DefaultMessage.Put(nx.msg)
				if poisonRejected.Load() {
					verdict = defense.VerdictPoisoned
				}
				return won.msg, verdict, nil
			default:
			}
			if poisonRejected.Load() {
				verdict = defense.VerdictPoisoned
			}
			return nx.msg, verdict, nil
		case <-errgroupDone:
			groupDone = true
			break waitLoop
		case <-ctx.Done():
			waitErr = ctx.Err()
			break waitLoop
		}
	}

	// On a caller cancellation the workers unwind under the canceled
	// queryCtx; wait (bounded) for the errgroup before the final drain so
	// no in-hand response's send lands after the drain and gets stranded
	// with the NXDOMAIN fallback reading a wrong answer.  The errgroupDone
	// exit already guarantees no worker remains.
	if !groupDone {
		select {
		case <-errgroupDone:
		case <-time.After(config.DefaultFanoutDrainWait):
		}
	}

	// Drain a NOERROR result that arrived concurrently with errgroupDone or
	// ctx cancellation: both select cases can be ready at once (Go picks
	// uniformly), and dropping the buffered response here would fall through
	// to the NXDOMAIN fallback with a wrong answer.
	select {
	case won := <-resultChan:
		if nx := nxdomainMsg.Load(); nx != nil {
			pool.DefaultMessage.Put(nx.msg)
		}
		if poisonRejected.Load() {
			verdict = defense.VerdictPoisoned
		}
		return won.msg, verdict, nil
	default:
	}

	// No NOERROR response — fall back to NXDOMAIN if one was collected.
	if nx := nxdomainMsg.Load(); nx != nil {
		if poisonRejected.Load() {
			verdict = defense.VerdictPoisoned
		}
		return nx.msg, verdict, nil
	}

	if poisonRejected.Load() {
		verdict = defense.VerdictPoisoned
	}
	if waitErr != nil {
		return nil, verdict, waitErr
	}
	// The level deadline can expire while the parent ctx has none — surface
	// DeadlineExceeded instead of a generic failure so callers can tell a
	// timeout from an all-servers refusal.
	if err := deadlineCtx.Err(); err != nil {
		return nil, verdict, err
	}
	if log.IsDebug() {
		log.Debugf("RECURSION: all %d nameservers failed for %s (zone=%s)", len(nameservers), question.Name, currentDomain)
	}
	return nil, verdict, errors.New("no successful response")
}

// retryWithoutEDNS attempts a query without EDNS options and sends the result
// to resultChan. Used as a FORMERR fallback per RFC 6891 §6.2.2.
func (r *Recursive) retryWithoutEDNS(ctx context.Context, resultChan chan<- nsResponse, cancel context.CancelFunc, server *config.UpstreamServer, question Question, detector PoisonDetector, currentDomain, normalizedQname string, poisonRejected *atomic.Bool) {
	if log.IsDebug() {
		log.Debugf("RECURSION: ns=%s FORMERR, retrying without EDNS (RFC 6891 §6.2.2) for %s %s", server.Address, question.Name, dns.TypeToString[question.Qtype])
	}

	bareMsg := pool.DefaultMessage.Get()
	defer pool.DefaultMessage.Put(bareMsg)
	zdnsutil.SetQuestionAny(bareMsg, question.Name, question.Qtype, question.Qclass)
	bareMsg.RecursionDesired = false

	retryCtx, retryCancel := context.WithTimeout(ctx, config.DefaultDNSQueryTimeout)
	defer retryCancel()
	retryResult := r.resolver.queryClient.ExecuteQuery(retryCtx, bareMsg, server)

	if retryResult.Error != nil {
		if log.IsDebug() {
			log.Debugf("RECURSION: ns=%s FORMERR retry failed: %v for %s %s", server.Address, retryResult.Error, question.Name, dns.TypeToString[question.Qtype])
		}
		return
	}
	if retryResult.Response == nil {
		return
	}
	// RFC 5452 §9.1: same question-echo gate as the main path.
	if !responseEchoesQuestion(retryResult.Response, question) {
		if log.IsDebug() {
			log.Debugf("RECURSION: ns=%s FORMERR retry question echo mismatch for %s %s", server.Address, question.Name, dns.TypeToString[question.Qtype])
		}
		pool.DefaultMessage.Put(retryResult.Response)
		return
	}

	retryRcode := retryResult.Response.Rcode
	if retryRcode != dns.RcodeSuccess && retryRcode != dns.RcodeNameError {
		if log.IsDebug() {
			log.Debugf("RECURSION: ns=%s FORMERR retry rcode=%s for %s %s", server.Address, dns.RcodeToString[retryRcode], question.Name, dns.TypeToString[question.Qtype])
		}
		pool.DefaultMessage.Put(retryResult.Response)
		return
	}

	// Reject hijacked responses in FORMERR retry path as well.
	// UDP-only heuristic — see the NOERROR branch in queryNameserversConcurrent.
	if r.poisonguard && server.Protocol == config.ProtoUDP {
		v := detector.Validate(currentDomain, normalizedQname, retryResult.Response)
		if v == defense.VerdictPoisoned {
			if log.IsDebug() {
				log.Debugf("RECURSION: rejecting poisoned FORMERR retry from %s", server.Address)
			}
			poisonRejected.Store(true)
			pool.DefaultMessage.Put(retryResult.Response)
			return
		}
	}

	select {
	case resultChan <- nsResponse{msg: retryResult.Response}:
		cancel()
	case <-ctx.Done():
		pool.DefaultMessage.Put(retryResult.Response)
	}
}

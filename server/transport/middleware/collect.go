// The datagram collect defense as a Middleware: spoofguard's multi-read
// state machine (spoof_state.go) with hopguard's TTL gate riding the same
// packets, driven over the pooled-socket capability the datagram line
// exposes (transport.DatagramCollect).  Ambiguous verdicts NEVER reach
// the wrapped line's single-read discipline (its first ID-matching
// datagram under injection is the spoof) — they surface to the fallback
// middleware, which is the TCP upgrade.  Pool failures fall through: the
// single-read response runs no defense discipline and its verified flag
// stays false.

package middleware

import (
	"context"
	"errors"
	"time"
	"zjdns/config"
	msgpool "zjdns/internal/pool"
	"zjdns/server/defense"
	"zjdns/server/transport"
	tpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
)

// CollectGuard is the datagram collect defense middleware.
type CollectGuard struct {
	next transport.Transport
	dc   transport.DatagramCollect
	// hop is the capability's shared TTL-fingerprint gate (nil = the line
	// runs no hopguard).
	hop *defense.HopGuard

	// timeout is the Stack's per-exchange budget — the machine's
	// maxDeadline when the caller carries none.
	timeout time.Duration
}

// NewCollectGuard composes the collect defense around a datagram line.
func NewCollectGuard(next transport.Transport, dc transport.DatagramCollect, timeout time.Duration) *CollectGuard {
	return &CollectGuard{
		next:    next,
		dc:      dc,
		hop:     dc.HopGuard(),
		timeout: timeout,
	}
}

// Unwrap exposes the wrapped line for capability walks (transport.WarmerFor).
func (g *CollectGuard) Unwrap() transport.Transport { return g.next }

// collectApplies reports whether the query takes the collect discipline:
// GFW only hijacks A/AAAA, and the machine runs when the upstream carries
// one of the datagram defenses.  Capsguard rides the collect discipline
// too: the 0x20 mismatch retry alone accepts the first datagram of the
// unrandomized re-query, so a case-blind injector wins the retry race —
// with the collect loop the bare non-EDNS fake lands in the low-priority
// fallback slot and the real EDNS echo outranks it.
func collectApplies(q *transport.Query) bool {
	if q == nil || q.Msg == nil || q.Server == nil {
		return false
	}
	isAQtype := len(q.Msg.Question) > 0 &&
		(dns.RRToType(q.Msg.Question[0]) == dns.TypeA ||
			dns.RRToType(q.Msg.Question[0]) == dns.TypeAAAA)
	return isAQtype &&
		(q.Server.HasDefense(config.DefenseSpoofguard) ||
			q.Server.HasDefense(config.DefenseHopguard) ||
			q.Server.HasDefense(config.DefenseCapsguard))
}

// Exchange runs the collect discipline when the query calls for it and
// falls through to the wrapped line otherwise (non A/AAAA, no flags, or a
// pool failure that a single-read attempt could still fix).
func (m *CollectGuard) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	if !collectApplies(q) {
		return m.next.Exchange(ctx, q)
	}
	resp, err := m.executeCollect(ctx, q.Msg, q.Server)
	if err == nil {
		return &transport.Response{Msg: resp, Protocol: config.ProtoUDP}, nil
	}
	// An ambiguity verdict must never reach the single-read pooled path —
	// its first ID-matching datagram under injection is the spoof.  Surface
	// it so the resolver retries over TCP (the fallback middleware).
	if errors.Is(err, ErrAmbiguous) || errors.Is(err, ErrAmbiguousNoConfirm) || errors.Is(err, ErrCollectClosed) ||
		errors.Is(err, ErrHopDrift) || errors.Is(err, errNoResponse) {
		return &transport.Response{Protocol: config.ProtoUDP, Error: err}, err
	}
	// Collect failed — fall through to the wrapped line's single-read
	// discipline (pooled single, proxy relay, or per-query dial).
	return m.next.Exchange(ctx, q)
}

// executeCollect sends the query over the pooled collect discipline —
// the spoofguard_state machine (semantics pinned by docs/poc/spoofguard
// and the regression tests).  The verified flag reports defense verification of
// the served datagram: the collect window/confirmation rules, minus the
// carve-out that a TTL-less winner (capture miss) under an armed baseline
// is not a positive verification.
func (m *CollectGuard) executeCollect(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	uc, err := m.dc.AcquireCollect(ctx, server)
	if err != nil {
		return nil, err
	}

	// HopGuard: the pooled socket captured TTLs in readLoop — wire the
	// fingerprint gate here.  A nil capture (no control-message support)
	// degrades to spoofguard-only behaviour: TTL=0 passes Validate and
	// never becomes confident.
	var hg *defense.HopGuard
	if server.HasDefense(config.DefenseHopguard) {
		hg = m.hop
		if uc.Capture() == nil {
			// nil capture is the defined degradation (proxy relays, non-unix
			// platforms) — Debug, not Warn: the recursive walk touches one
			// new NS address after another, and a Warn per address floods.
			m.dc.WarnCaptureUnavailable(server.Address)
		}
	}

	originalID := msg.ID
	maxDeadline := time.Now().Add(m.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(maxDeadline) {
		maxDeadline = dl
	}

	// One timer per collect window, Reset per iteration — time.After inside
	// the select allocates a fresh timer every poll.
	pollTimer := time.NewTimer(config.DefaultSpoofguardPollInterval)
	defer pollTimer.Stop()

	// previous holds the best candidate of the prior round when it was
	// ambiguous (a bare single-answer non-EDNS response).  A matching repeat
	// confirms it as the real server's answer — GFW fakes vary per packet
	// while the real answer is deterministic — and an ambiguous response is
	// NEVER served without that confirmation (pure UDP, no TCP fallback).
	var previous *dns.Msg
	// prevRoundSigs holds the prior round's divergent EDNS candidates by
	// answer signature for cross-round confirmation (ownership included).
	var prevRoundSigs map[string]candidateSig
	// drainPrevRounds returns the held candidates to the pool — every exit
	// reachable after the divergent round stored them calls it (a fresh
	// exit added to the post-divergent flow must drain: pool hygiene, no
	// test hook in internal/pool).
	drainPrevRounds := func() {
		for _, c := range prevRoundSigs {
			msgpool.DefaultMessage.Put(c.msg)
		}
		prevRoundSigs = nil
	}

	for round := 0; ; round++ {
		trackingID := uc.NextID()
		msg.ID = trackingID
		// Pooled pack buffer per round — released after ExchangeCollect's
		// synchronous write (see the pooled single-read path).
		packBuf := msgpool.AcquirePackBuf()
		msg.Data = packBuf
		packErr := msg.Pack()
		msgData := msg.Data
		if packErr != nil {
			msgpool.ReleasePackBuf(packBuf)
			msg.Data = nil
			if previous != nil {
				msgpool.DefaultMessage.Put(previous)
			}
			drainPrevRounds()
			return nil, packErr
		}
		if cap(msgData) != msgpool.UDPBufferSize {
			msgpool.ReleasePackBuf(packBuf) // Pack grew past the class — recycle it, drop the grown buffer
		}
		msg.Data = nil
		msg.ID = originalID

		matchKey := tpool.IDKey(trackingID)
		collectCh, err := uc.ExchangeCollect(ctx, msgData, matchKey)
		msgpool.ReleasePackBuf(msgData) // class-capacity check inside; grown buffers are dropped
		if err != nil {
			if uc.IsDead() {
				m.dc.EvictDead(uc)
			}
			if previous != nil {
				msgpool.DefaultMessage.Put(previous)
			}
			drainPrevRounds()
			return nil, err
		}

		roundStart := time.Now()
		sg := spoofguardState{roundStart: roundStart}
		// Round-local retransmit state: a silent round or one that only
		// saw untrusted bare non-EDNS fakes / HopGuard-rejected packets
		// re-sends the query with the same tracking ID so a dropped
		// overseas reply recovers inside round 1 instead of burning the
		// full collect window or 1s retransmit.
		roundRetransmits := 0
		hopRejected := 0
	collect:
		for {
			select {
			case <-ctx.Done():
				if sg.last != nil {
					msgpool.DefaultMessage.Put(sg.last)
				}
				if sg.prev != nil {
					msgpool.DefaultMessage.Put(sg.prev)
				}
				if sg.nonEDNS != nil {
					msgpool.DefaultMessage.Put(sg.nonEDNS)
				}
				if previous != nil {
					msgpool.DefaultMessage.Put(previous)
				}
				drainPrevRounds()
				uc.ReleaseCollect(matchKey)
				return nil, ctx.Err()
			case pkt, ok := <-collectCh:
				if !ok {
					// The conn died mid-collect: return the other candidates
					// to the pool — only sg.last is handed to the caller.
					uc.ReleaseCollect(matchKey)
					if sg.prev != nil {
						msgpool.DefaultMessage.Put(sg.prev)
					}
					if sg.nonEDNS != nil {
						msgpool.DefaultMessage.Put(sg.nonEDNS)
					}
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					drainPrevRounds()
					if sg.last != nil && (!sg.divergentEDNS || sg.confirmed) &&
						time.Since(sg.lastRecv) > sg.collectWindow() {
						// Only a corroborated (or window-elapsed) candidate may
						// be served when the conn dies — the same silence rule
						// the live path enforces at the window poll.  A
						// candidate that arrived inside the window has seen no
						// corroboration, and an injector that can kill the
						// socket (forged ICMP) would otherwise turn conn death
						// into an instant serve; fail closed (TCP fallback).
						sg.last.ID = originalID // tracking ID must not escape
						return sg.last, nil
					}
					// Fail-closed exit: the unverified candidate is dropped
					// — back to the pool, or a pooled message is lost.
					if sg.last != nil {
						msgpool.DefaultMessage.Put(sg.last)
					}
					return nil, ErrCollectClosed
				}
				// Gate on 12 bytes first — processPacket reads raw[8..11] (the
				// header behind Msg.Data's 2-byte length prefix) for the
				// fast-signal checks; a 2-9 byte datagram with a matching ID
				// would index out of range (the multi-read path gates the
				// datagram at 12 bytes).  ID/length validation also runs BEFORE
				// HopGuard Feed so that stray datagrams never enter the TTL
				// histogram.
				if len(pkt.Data) < dns.MsgPrefixSize+12 ||
					uint16(pkt.Data[dns.MsgPrefixSize])<<8|uint16(pkt.Data[dns.MsgPrefixSize+1]) != trackingID {
					pkt.Release() // every rejected packet returns its tiered buffer
					continue
				}
				// HopGuard: validate gates packet acceptance; Feed happens
				// only after spoofguard accepts the response (below).
				if hg != nil && !hg.Validate(server.Address, pkt.TTL) {
					hopRejected++
					if hg.ShouldSampleRejected(server.Address) {
						hg.FeedRejected(server.Address, pkt.TTL)
					}
					pkt.Release()
					continue
				}
				ttlConfident := hg != nil && hg.Confident(server.Address) && pkt.TTL != 0
				resp := sg.processPacket(pkt.Data, len(pkt.Data), msg, server.Address, ttlConfident, pkt.TTL)
				pkt.Release()
				if resp != nil {
					// Safe: fast-return (AN≥2/NS>0/AD=1), TTL-confident EDNS,
					// repeat-confirmed, or hopguard-armed direct path.
					if sg.last != nil && sg.last != resp {
						msgpool.DefaultMessage.Put(sg.last)
					}
					if sg.prev != nil && sg.prev != resp {
						msgpool.DefaultMessage.Put(sg.prev)
					}
					if sg.nonEDNS != nil && sg.nonEDNS != resp {
						msgpool.DefaultMessage.Put(sg.nonEDNS)
					}
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					// Baseline honesty: feed only when the TTL gate is armed
					// (Validate filtered this packet) or the answer was
					// corroborated by an identical repeat — the raw
					// fast-signal bits are forgeable, so feeding them into
					// an unarmed histogram is how a baseline gets poisoned.
					if hg != nil && (hg.Confident(server.Address) || sg.confirmed || sg.remoteArrival()) {
						hg.Feed(server.Address, pkt.TTL)
					}
					drainPrevRounds()
					resp.ID = originalID
					uc.ReleaseCollect(matchKey)
					return resp, nil
				}
			case <-pollTimer.C:
				now := time.Now()
				// Adaptive re-arm: with candidates collected, wake exactly
				// when the silence window expires instead of a fixed 100ms
				// cadence — the fixed poll quantised the 150ms single window
				// to 150-250ms actual waits (avg +50ms per window-bound
				// response).  Window semantics are unchanged: the same
				// silence must still elapse before a candidate is served.
				next := config.DefaultSpoofguardPollInterval
				if sg.last != nil || sg.nonEDNS != nil {
					if remaining := sg.collectWindow() - now.Sub(sg.lastRecv); remaining > 0 && remaining < next {
						next = remaining
					}
				}
				if sg.last == nil && roundRetransmits == 0 && (hopRejected > 0 || (sg.nonEDNS != nil && !sg.nonEDNSSafe)) {
					if rem := config.DefaultSpoofguardFastRetransmit - now.Sub(roundStart); rem > 0 && rem < next {
						next = rem
					}
				}
				pollTimer.Reset(next)
				if sg.last != nil && now.Sub(sg.lastRecv) > sg.collectWindow() {
					// Divergent EDNS candidates: an EDNS-capable forger
					// ties the real answer on richness and pickBest's
					// random tie-break is a coin flip.  The real answer is
					// deterministic across re-queries while the forger
					// varies per packet — serve only a signature present
					// in BOTH rounds; comparing picks would just compare
					// two coin flips.
					if sg.divergentEDNS && !sg.confirmed {
						// takeCandidates absorbed prev+last into the signature
						// set; the round's nonEDNS fallback never joins it (an
						// EDNS-divergent round by definition saw EDNS
						// candidates).  Drop it here — every exit below either
						// serves, rebuilds the state next round, or returns
						// fail-closed, and a stale nonEDNS would leak the
						// pooled message into the fresh spoofguardState.
						if sg.nonEDNS != nil {
							msgpool.DefaultMessage.Put(sg.nonEDNS)
							sg.nonEDNS = nil
						}
						roundsLeft := round+1 < config.DefaultSpoofguardConfirmRounds && !now.After(maxDeadline)
						sigs := sg.takeCandidates()
						putAll := func(keep map[string]candidateSig, exclude *dns.Msg) {
							for _, c := range keep {
								if c.msg != exclude {
									msgpool.DefaultMessage.Put(c.msg)
								}
							}
						}
						if prevRoundSigs != nil {
							var match *dns.Msg
							var matchTTL uint8
							for sig, c := range sigs {
								if _, ok := prevRoundSigs[sig]; ok {
									match, matchTTL = c.msg, c.ttl
									break
								}
							}
							if match != nil {
								if hg != nil {
									hg.Feed(server.Address, matchTTL)
								}
								putAll(sigs, match)
								putAll(prevRoundSigs, nil)
								if previous != nil {
									msgpool.DefaultMessage.Put(previous)
								}
								match.ID = originalID
								uc.ReleaseCollect(matchKey)
								return match, nil
							}
							// No signature repeated across rounds — every
							// candidate varied, so none is corroborated.
							putAll(sigs, nil)
							putAll(prevRoundSigs, nil)
							prevRoundSigs = nil
							if previous != nil {
								msgpool.DefaultMessage.Put(previous)
								previous = nil // loop continues — a later exit must not Put the same pointer twice
							}
							if !roundsLeft {
								uc.ReleaseCollect(matchKey)
								return nil, ErrAmbiguousNoConfirm
							}
							// The next round registers under a fresh matchKey —
							// this round's registration must not outlive it.
							uc.ReleaseCollect(matchKey)
							break collect // fresh divergent round
						}
						if !roundsLeft {
							putAll(sigs, nil)
							if previous != nil {
								msgpool.DefaultMessage.Put(previous)
							}
							uc.ReleaseCollect(matchKey)
							return nil, ErrAmbiguousNoConfirm
						}
						prevRoundSigs = sigs // ownership moves
						if previous != nil {
							msgpool.DefaultMessage.Put(previous)
							previous = nil // loop continues — a later exit must not Put the same pointer twice
						}
						// The next round registers under a fresh matchKey —
						// this round's registration must not outlive it.
						uc.ReleaseCollect(matchKey)
						break collect // re-query in the next round
					}
					// Single / repeat-confirmed EDNS candidate — safe,
					// return directly.  Feed the baseline from confirmed
					// repeats, armed traffic, or a remote-shaped arrival:
					// a sole candidate that took the full round-trip window
					// to arrive is the same packet the serving verdict
					// already trusts (collectWindow's RemoteSingleWindow
					// branch).  A near-path forgery racing the real answer
					// arrives inside the local window and never meets this
					// branch; divergent picks never reach here.
					resp, respTTL := sg.pickBest()
					if hg != nil && (hg.Confident(server.Address) || sg.confirmed || sg.remoteArrival()) {
						hg.Feed(server.Address, respTTL)
					}
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					drainPrevRounds()
					resp.ID = originalID
					uc.ReleaseCollect(matchKey)
					return resp, nil
				}
				if sg.last == nil && sg.nonEDNS != nil && now.Sub(sg.lastRecv) > sg.collectWindow() {
					resp, respTTL := sg.pickBest()
					uc.ReleaseCollect(matchKey)
					if sg.nonEDNSSafe {
						// CNAME-bearing — served directly (no confirmation
						// re-query latency).  The baseline learns from the
						// same gate as the pickBest path above: an armed
						// baseline, a confirmed repeat, or the remote-shaped
						// arrival the serving verdict already trusts.
						if hg != nil && (hg.Confident(server.Address) || sg.confirmed || sg.remoteArrival()) {
							hg.Feed(server.Address, respTTL)
						}
						if previous != nil {
							msgpool.DefaultMessage.Put(previous)
						}
						drainPrevRounds()
						resp.ID = originalID
						return resp, nil
					}
					// Ambiguous bare single-answer non-EDNS (even a lone
					// packet — injectors do not always emit two copies per
					// 5-tuple): confirm with a matching re-query before
					// serving (pure UDP), or fail closed to TCP fallback.
					if previous != nil && sameUDPAnswer(previous, resp) {
						if hg != nil {
							hg.Feed(server.Address, respTTL)
						}
						msgpool.DefaultMessage.Put(previous)
						drainPrevRounds()
						resp.ID = originalID
						return resp, nil
					}
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					previous = resp
					if round+1 >= config.DefaultSpoofguardConfirmRounds || now.After(maxDeadline) {
						msgpool.DefaultMessage.Put(resp)
						drainPrevRounds()
						return nil, ErrAmbiguousNoConfirm
					}
					break collect // re-query in the next round
				}
				needSilentRetransmit := sg.last == nil && sg.nonEDNS == nil && sg.prev == nil &&
					roundRetransmits < config.DefaultUDPRetransmitCount &&
					((hopRejected > 0 && roundRetransmits == 0 && now.Sub(roundStart) >= config.DefaultSpoofguardFastRetransmit) ||
						now.Sub(roundStart) > config.DefaultUDPRetransmitInterval)
				needFakeRetransmit := sg.last == nil && sg.nonEDNS != nil && !sg.nonEDNSSafe &&
					roundRetransmits == 0 && now.Sub(roundStart) >= config.DefaultSpoofguardFastRetransmit
				if needSilentRetransmit || needFakeRetransmit {
					// Silent round or only untrusted fakes/HopGuard-rejected
					// packets seen — the real response was likely dropped on
					// an overseas link.  Re-send with the same tracking ID so
					// a late duplicate still matches this round's registration.
					roundRetransmits++
					roundStart = now
					rtBuf := msgpool.AcquirePackBuf()
					msg.ID = trackingID
					msg.Data = rtBuf
					rtErr := msg.Pack()
					if rtErr == nil && uc.WriteQuery(msg.Data) != nil {
						rtErr = ErrCollectClosed
					}
					msgpool.ReleasePackBuf(rtBuf) // class-capacity check inside
					msg.Data = nil
					msg.ID = originalID
					if rtErr != nil {
						if previous != nil {
							msgpool.DefaultMessage.Put(previous)
						}
						// needFakeRetransmit implies a held nonEDNS fallback:
						// the re-query that was supposed to replace it is
						// gone, so the pooled message leaves with this exit.
						if sg.nonEDNS != nil {
							msgpool.DefaultMessage.Put(sg.nonEDNS)
							sg.nonEDNS = nil
						}
						drainPrevRounds()
						uc.ReleaseCollect(matchKey)
						return nil, rtErr
					}
				}
				// TTL-drift early exit: every datagram of the round was
				// hop-rejected and the retransmit budget exhausted — the
				// armed baseline no longer matches the upstream's real TTL
				// (anycast reroute, PoP change), so every later round rejects
				// the same way.  Surface to the TCP fallback now instead of
				// burning the remaining budget; the histogram re-learns at
				// its own cadence (FeedRejected sampling + the rebuild timer).
				if hopRejected > 0 && sg.last == nil && sg.nonEDNS == nil && sg.prev == nil &&
					roundRetransmits >= config.DefaultUDPRetransmitCount {
					// Same held-state release as every sibling exit: an
					// ambiguous bare re-query round leaves `previous` live
					// (collect.go's `previous = resp` break-collect), and a
					// still-unconfirmed divergent round leaves prevRoundSigs
					// moved in — while all three state slots read nil, which
					// is exactly the shape the later all-rejected rounds
					// produce.
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					drainPrevRounds()
					uc.ReleaseCollect(matchKey)
					return nil, ErrHopDrift
				}
				if now.After(maxDeadline) {
					// Classify before pickBest — it clears the winning slot.
					// Divergent-unconfirmed candidates are never safe: a
					// forger dripping varied answers under the window length
					// keeps every window alive, so the deadline is exactly
					// where the last-injected packet would win pickBest's
					// coin flip.
					safe := (sg.last != nil || sg.nonEDNSSafe) && (!sg.divergentEDNS || sg.confirmed)
					resp, respTTL := sg.pickBest()
					if resp == nil {
						if previous != nil {
							msgpool.DefaultMessage.Put(previous)
						}
						drainPrevRounds()
						uc.ReleaseCollect(matchKey)
						return nil, errNoResponse
					}
					if safe {
						// Same feed gate as the pickBest path: armed
						// traffic, a confirmed repeat, or a remote-shaped
						// arrival (the packet the serving verdict trusts).
						if hg != nil && (hg.Confident(server.Address) || sg.confirmed || sg.remoteArrival()) {
							hg.Feed(server.Address, respTTL)
						}
						if previous != nil {
							msgpool.DefaultMessage.Put(previous)
						}
						drainPrevRounds()
						resp.ID = originalID
						uc.ReleaseCollect(matchKey)
						return resp, nil
					}
					// Ambiguous at the deadline — never serve it.
					msgpool.DefaultMessage.Put(resp)
					if previous != nil {
						msgpool.DefaultMessage.Put(previous)
					}
					drainPrevRounds()
					uc.ReleaseCollect(matchKey)
					return nil, ErrAmbiguous
				}
			}
		}
	}
}

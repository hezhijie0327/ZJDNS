package plain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/resolv"
	"zjdns/server/defense"
	proxy "zjdns/server/proxy"
	socks5 "zjdns/server/proxy/socks5"
	zpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
)

// ExecuteUDP sends a DNS query over UDP to the upstream server, optionally
// routing through a SOCKS5 proxy. When server.HasDefense(config.DefenseSpoofguard) is true, uses raw
// socket multi-read to capture both GFW-injected fakes and the real response,
// returning the best candidate (EDNS preferred, richer answer wins, random
// tie-break).  The boolean reports a positive per-query defense verification:
// true only when the response was accepted through the pooled collect
// discipline; single-read fallbacks accept a datagram on ID match alone and
// report false, so the defense-uncertainty marking at the ExecuteQuery level
// never mistakes them for verified.
func (c *Client) ExecuteUDP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, bool, error) {
	if msg == nil {
		return nil, false, errors.New("nil query message")
	}
	if server == nil {
		return nil, false, errors.New("nil server config")
	}
	proxyDialer := c.getProxy(server)

	// GFW only hijacks A/AAAA — skip multi-read for other QTYPEs.
	// Capsguard rides the collect discipline too: the 0x20 mismatch retry
	// alone accepts the first datagram of the unrandomized re-query, so a
	// case-blind injector wins the retry race — with the collect loop the
	// bare non-EDNS fake lands in the low-priority fallback slot and the
	// real EDNS echo outranks it.
	isAQtype := len(msg.Question) > 0 &&
		(dns.RRToType(msg.Question[0]) == dns.TypeA ||
			dns.RRToType(msg.Question[0]) == dns.TypeAAAA)

	if isAQtype && (server.HasDefense(config.DefenseSpoofguard) || server.HasDefense(config.DefenseHopguard) || server.HasDefense(config.DefenseCapsguard)) {
		if c.udpPool != nil {
			// Pooled collect mode — readLoop captures the IP TTL via
			// control messages, so both spoofguard and hopguard run over
			// the pooled sockets (proxy ASSOCIATE sockets included; hopguard
			// TTL capture degrades to unavailable over SOCKS5).
			resp, verified, err := c.executeUDPCollect(ctx, msg, server)
			if err == nil {
				return resp, verified, nil
			}
			// An ambiguity verdict must never reach the single-read pooled
			// path below — its first ID-matching datagram under injection is
			// the spoof.  Surface it so the resolver retries over TCP.
			if errors.Is(err, errAmbiguous) || errors.Is(err, errAmbiguousNoConfirm) {
				return nil, false, err
			}
			// Pooled collect failed — fall through to pooled single.  The
			// single-read response below runs no defense discipline; its
			// verified flag stays false.
		}
	}

	// Pooled path: reuse connected UDP sockets, proxied ASSOCIATE relays
	// included (see pool/udp.go).
	if c.udpPool != nil {
		resp, verified, err := c.executeUDPPooled(ctx, msg, server)
		if err == nil {
			return resp, verified, nil
		}
		// A canceled/expired context can never succeed past this point,
		// and the pool's saturation errors exist precisely to bound
		// concurrent dials — falling through to a per-query dial either
		// re-dials on a dead context or bypasses the caps.  Fall through
		// to a per-query dial only for pool failures a fresh socket could
		// still fix (write errors, closed connections).
		if ctx.Err() != nil ||
			errors.Is(err, zpool.ErrNoAvailableSocket) ||
			errors.Is(err, zpool.ErrMaxConnsReached) ||
			errors.Is(err, zpool.ErrPoolShutdown) {
			return nil, false, err
		}
	}

	// Pool unavailable or failed — per-query dials.
	if proxyDialer != nil {
		resp, err := c.exchangeViaProxyUDP(ctx, msg, server.Address, proxyDialer)
		return resp, false, err
	}

	resp, err := c.exchangeOneShotUDP(ctx, msg, server.Address)
	return resp, false, err
}

// exchangeOneShotUDP is the per-query-dial fallback for pool failures a fresh
// socket could still fix.  It dials, sends once, and reads until a datagram
// carrying the query ID and echoing the question arrives or the deadline
// expires — the same contract the pooled path gives a query, minus the socket
// reuse.
func (c *Client) exchangeOneShotUDP(ctx context.Context, msg *dns.Msg, addr string) (*dns.Msg, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	var d net.Dialer
	d.Control = recvErrControl
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial udp: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// UDP datagrams carry the message only — Msg.Data's 2-byte TCP-style
	// length prefix (MsgPrefixSize) is stripped on write.
	if _, err := conn.Write(msg.Data[dns.MsgPrefixSize:]); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	// Protocol-max read bound: the pooled path caps at 16 KiB, but this cold
	// path would rather over-allocate once than truncate mid-record (a
	// half-record breaks Unpack where a TC-flagged response would not).
	// Datagrams are read at MsgPrefixSize so the delivered Msg.Data is
	// fork-style: length prefix + datagram.
	buf := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize)
	for {
		n, err := conn.Read(buf[dns.MsgPrefixSize:])
		if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}
		// ID match guards against stale replies from a previous query on a
		// recycled NAT mapping; anything else is read and discarded.
		if n < 12 ||
			buf[dns.MsgPrefixSize] != msg.Data[dns.MsgPrefixSize] ||
			buf[dns.MsgPrefixSize+1] != msg.Data[dns.MsgPrefixSize+1] {
			continue
		}
		response := pool.DefaultMessage.Get()
		response.Data = buf[:dns.MsgPrefixSize+n]
		binary.BigEndian.PutUint16(response.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		if err := response.Unpack(); err != nil {
			pool.DefaultMessage.Put(response)
			return nil, fmt.Errorf("unpack: %w", err)
		}
		response.Data = nil
		// Question verification (RFC 7766 §7 discipline) — a stale/duplicated
		// datagram can carry this query's ID for a different question.
		if !matchQuestion(response, msg) {
			pool.DefaultMessage.Put(response)
			continue
		}
		return response, nil
	}
}

// acquireUDP gets a pooled UDP socket for the server, dialing through the
// SOCKS5 proxy when configured.  The pool key includes the proxy so direct
// and proxied sockets never share a relay, and the ASSOCIATE handshake is
// paid once per socket instead of per query.  wantTTL requests IP TTL
// capture on freshly dialed sockets — it is part of the KEY as well: TTL
// capture is a per-socket dial-time property, so a TTL-less socket pooled
// under the same key would silently disable hopguard for every later
// hopguard-enabled query that reuses it.
func (c *Client) acquireUDP(ctx context.Context, addr, proxyURL string, wantTTL bool, proxyDialer proxy.Dialer) (*zpool.UDPConn, error) {
	key := addr
	if proxyURL != "" {
		key = addr + "|" + proxyURL
	}
	if wantTTL {
		key += "|ttl"
	}
	return c.udpPool.Acquire(ctx, key, addr, wantTTL, func(dialCtx context.Context, a string) (net.Conn, error) {
		if proxyDialer != nil {
			return proxyDialer.DialUDP(dialCtx, a)
		}
		var d net.Dialer
		d.Control = recvErrControl
		return resolv.Default.DialContext(dialCtx, "udp", a, &d)
	})
}

// executeUDPPooled sends a query over a pooled UDP socket.  The query ID is
// rewritten to a per-socket tracking ID (demultiplexing key); the response is
// verified against the original question before being returned — a misrouted
// datagram (ID collision after wrap-around, or a buggy server echoing a stale
// reply) can never be served as this query's response.
// executeUDPPooled serves a query over a pooled single-read socket.  The
// verified flag reports per-datagram defense verification: an armed hopguard
// baseline plus this datagram's captured TTL passing the fingerprint window —
// an armed baseline alone never clears a datagram.
func (c *Client) executeUDPPooled(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, bool, error) {
	uc, err := c.acquireUDP(ctx, server.Address, server.Proxy, server.HasDefense(config.DefenseHopguard), c.getProxy(server))
	if err != nil {
		return nil, false, err
	}

	originalID := msg.ID
	trackingID := uc.NextID()
	msg.ID = trackingID
	// Pack into a pooled buffer — msg.Pack reuses msg.Data's capacity, and
	// Message.Put zeroes Data, so this avoids the per-query pack allocation.
	// The buffer is released only after Exchange has consumed msgData (a
	// concurrent PackQuery would otherwise overwrite the wire in flight).
	packBuf := pool.AcquirePackBuf()
	msg.Data = packBuf
	packErr := msg.Pack()
	msgData := msg.Data
	if packErr != nil {
		pool.ReleasePackBuf(packBuf)
		msg.Data = nil
		msg.ID = originalID
		return nil, false, packErr
	}
	if cap(msgData) != pool.UDPBufferSize {
		pool.ReleasePackBuf(packBuf) // Pack grew past the class — recycle it, drop the grown buffer
	}
	msg.Data = nil
	msg.ID = originalID

	payload, respTTL, err := uc.Exchange(ctx, msgData, zpool.IDKey(trackingID))
	pool.ReleasePackBuf(msgData) // class-capacity check inside; grown buffers are dropped
	if err != nil {
		if uc.IsDead() {
			c.udpPool.Remove(uc)
		}
		return nil, false, err
	}

	response := pool.DefaultMessage.Get()
	response.Data = payload
	if err := response.Unpack(); err != nil {
		// Return the pooled payload buffer.
		zpool.ReleaseUDPPayload(payload)
		pool.DefaultMessage.Put(response)
		return nil, false, err
	}
	response.Data = nil
	// Payload consumed (unpacked, no longer referenced) — return it.
	zpool.ReleaseUDPPayload(payload)
	response.ID = originalID

	// Question verification (RFC 7766 §7 discipline): the routing key was the
	// ID, but a stale/duplicated datagram could carry a matching ID for a
	// different question.
	if !matchQuestion(response, msg) {
		pool.DefaultMessage.Put(response)
		return nil, false, errQuestionMismatch
	}
	// Per-datagram hopguard verification for every qtype: the socket's TTL
	// capture gates this exact datagram against the armed fingerprint.  TTL
	// 0 (capture unavailable) is never a positive verification.
	var hg *defense.HopGuard
	if server.HasDefense(config.DefenseHopguard) {
		hg = c.hopGuard
	}
	verified := hg != nil && hg.Confident(server.Address) && respTTL != 0 && hg.Validate(server.Address, respTTL)
	return response, verified, nil
}

// executeUDPCollect sends a query over a pooled UDP socket and collects
// multiple responses via the pool's collect mode — the spoofguard state
// machine runs in this goroutine, reusing the pooled connection across
// queries.  HopGuard TTL validation gates the same packets (the pool's
// readLoop captures the IP TTL via control messages); when capture is
// unavailable (e.g. Windows), HopGuard degrades to TTL-less operation.
// executeUDPCollect serves a query over the pooled collect discipline.  The
// verified flag reports defense verification of the served datagram: the
// collect window/confirmation rules, minus the carve-out that a TTL-less
// winner (capture miss) under an armed baseline is not a positive
// verification.
func (c *Client) executeUDPCollect(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, bool, error) {
	uc, err := c.acquireUDP(ctx, server.Address, server.Proxy, server.HasDefense(config.DefenseHopguard), c.getProxy(server))
	if err != nil {
		return nil, false, err
	}

	// HopGuard: the pooled socket captured TTLs in readLoop — wire the
	// fingerprint gate here.  A nil capture (no control-message support)
	// degrades to spoofguard-only behaviour: TTL=0 passes Validate and
	// never becomes confident.
	var hg *defense.HopGuard
	if server.HasDefense(config.DefenseHopguard) {
		hg = c.hopGuard
		if uc.Capture() == nil {
			// nil capture is the defined degradation (proxy relays, non-unix
			// platforms) — Debug, not Warn: the recursive walk touches one
			// new NS address after another, and a Warn per address floods.
			if _, warned := c.hopguardWarned.LoadOrStore(server.Address, struct{}{}); !warned {
				log.Debugf("UPSTREAM: hopguard TTL/HopLimit capture not available on %s", server.Address)
			}
		}
	}

	originalID := msg.ID
	maxDeadline := time.Now().Add(c.timeout)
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

	for round := 0; ; round++ {
		trackingID := uc.NextID()
		msg.ID = trackingID
		// Pooled pack buffer per round — released after ExchangeCollect's
		// synchronous write (see executeUDPPooled).
		packBuf := pool.AcquirePackBuf()
		msg.Data = packBuf
		packErr := msg.Pack()
		msgData := msg.Data
		if packErr != nil {
			pool.ReleasePackBuf(packBuf)
			msg.Data = nil
			if previous != nil {
				pool.DefaultMessage.Put(previous)
			}
			return nil, false, packErr
		}
		if cap(msgData) != pool.UDPBufferSize {
			pool.ReleasePackBuf(packBuf) // Pack grew past the class — recycle it, drop the grown buffer
		}
		msg.Data = nil
		msg.ID = originalID

		matchKey := zpool.IDKey(trackingID)
		collectCh, err := uc.ExchangeCollect(ctx, msgData, matchKey)
		pool.ReleasePackBuf(msgData) // class-capacity check inside; grown buffers are dropped
		if err != nil {
			if uc.IsDead() {
				c.udpPool.Remove(uc)
			}
			if previous != nil {
				pool.DefaultMessage.Put(previous)
			}
			return nil, false, err
		}

		var sg spoofguardState
		// Round-local retransmit state: a fully silent round (no candidate,
		// no fallback slot — at most hopguard-rejected junk) re-sends the
		// query after DefaultUDPRetransmitInterval, mirroring the
		// single-read Exchange path; without it one lost datagram burns the
		// whole budget and falls to TCP.
		roundStart := time.Now()
		roundRetransmits := 0
		// winnerVerified carves out the TTL-less winner: under an armed
		// baseline a datagram without captured TTL passed no fingerprint
		// check, so serving it is not a positive per-query verification.
		winnerVerified := func(ttl uint8) bool {
			return hg == nil || !hg.Confident(server.Address) || ttl != 0
		}
	collect:
		for {
			select {
			case <-ctx.Done():
				if sg.last != nil {
					pool.DefaultMessage.Put(sg.last)
				}
				if sg.prev != nil {
					pool.DefaultMessage.Put(sg.prev)
				}
				if sg.nonEDNS != nil {
					pool.DefaultMessage.Put(sg.nonEDNS)
				}
				if previous != nil {
					pool.DefaultMessage.Put(previous)
				}
				for _, c := range prevRoundSigs {
					pool.DefaultMessage.Put(c.msg)
				}
				uc.ReleaseCollect(matchKey)
				return nil, false, ctx.Err()
			case pkt, ok := <-collectCh:
				if !ok {
					// The conn died mid-collect: return the other candidates
					// to the pool — only sg.last is handed to the caller.
					uc.ReleaseCollect(matchKey)
					if sg.prev != nil {
						pool.DefaultMessage.Put(sg.prev)
					}
					if sg.nonEDNS != nil {
						pool.DefaultMessage.Put(sg.nonEDNS)
					}
					if previous != nil {
						pool.DefaultMessage.Put(previous)
					}
					for _, c := range prevRoundSigs {
						pool.DefaultMessage.Put(c.msg)
					}
					if sg.last != nil && (!sg.divergentEDNS || sg.confirmed) {
						// Only a corroborated (or single-window) candidate may
						// be served when the conn dies — a divergent-round
						// candidate was never confirmed across rounds, and
						// serving it here bypasses the cross-round check the
						// live path enforces (fail-closed: TCP fallback).
						sg.last.ID = originalID // tracking ID must not escape
						return sg.last, winnerVerified(sg.lastTTL), nil
					}
					return nil, false, errCollectClosed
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
					if hg.ShouldSampleRejected(server.Address) {
						hg.FeedRejected(server.Address, pkt.TTL)
					}
					pkt.Release()
					continue
				}
				ttlConfident := hg != nil && hg.Confident(server.Address) && pkt.TTL != 0
				resp := sg.processPacket(pkt.Data, len(pkt.Data), msg, server.Address, ttlConfident, pkt.TTL, server.HasDefense(config.DefenseSpoofguard))
				pkt.Release()
				if resp != nil {
					// Safe: fast-return (AN≥2/NS>0/AD=1), TTL-confident EDNS,
					// repeat-confirmed, or hopguard-armed direct path.
					if sg.last != nil && sg.last != resp {
						pool.DefaultMessage.Put(sg.last)
					}
					if sg.prev != nil && sg.prev != resp {
						pool.DefaultMessage.Put(sg.prev)
					}
					if sg.nonEDNS != nil && sg.nonEDNS != resp {
						pool.DefaultMessage.Put(sg.nonEDNS)
					}
					if previous != nil {
						pool.DefaultMessage.Put(previous)
					}
					// Baseline honesty: feed only when the TTL gate is armed
					// (Validate filtered this packet) or the answer was
					// corroborated by an identical repeat — the raw
					// fast-signal bits are forgeable, so feeding them into
					// an unarmed histogram is how a baseline gets poisoned.
					if hg != nil && (hg.Confident(server.Address) || sg.confirmed) {
						hg.Feed(server.Address, pkt.TTL)
					}
					resp.ID = originalID
					uc.ReleaseCollect(matchKey)
					return resp, winnerVerified(pkt.TTL), nil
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
						roundsLeft := round+1 < config.DefaultSpoofguardConfirmRounds && !now.After(maxDeadline)
						sigs := sg.takeCandidates()
						putAll := func(keep map[string]candidateSig, exclude *dns.Msg) {
							for _, c := range keep {
								if c.msg != exclude {
									pool.DefaultMessage.Put(c.msg)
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
									pool.DefaultMessage.Put(previous)
								}
								match.ID = originalID
								uc.ReleaseCollect(matchKey)
								return match, winnerVerified(matchTTL), nil
							}
							// No signature repeated across rounds — every
							// candidate varied, so none is corroborated.
							putAll(sigs, nil)
							putAll(prevRoundSigs, nil)
							prevRoundSigs = nil
							if previous != nil {
								pool.DefaultMessage.Put(previous)
								previous = nil // loop continues — a later exit must not Put the same pointer twice
							}
							if !roundsLeft {
								uc.ReleaseCollect(matchKey)
								return nil, false, errAmbiguousNoConfirm
							}
							// The next round registers under a fresh matchKey —
							// this round's registration must not outlive it.
							uc.ReleaseCollect(matchKey)
							break collect // fresh divergent round
						}
						if !roundsLeft {
							putAll(sigs, nil)
							if previous != nil {
								pool.DefaultMessage.Put(previous)
							}
							uc.ReleaseCollect(matchKey)
							return nil, false, errAmbiguousNoConfirm
						}
						prevRoundSigs = sigs // ownership moves
						if previous != nil {
							pool.DefaultMessage.Put(previous)
							previous = nil // loop continues — a later exit must not Put the same pointer twice
						}
						// The next round registers under a fresh matchKey —
						// this round's registration must not outlive it.
						uc.ReleaseCollect(matchKey)
						break collect // re-query in the next round
					}
					// Single / repeat-confirmed EDNS candidate — safe,
					// return directly.  Feed the baseline only when armed
					// or when the window saw a single datagram (corroborated
					// by silence); divergent picks never reach here.
					resp, respTTL := sg.pickBest()
					if hg != nil && (hg.Confident(server.Address) || sg.packets == 1) {
						hg.Feed(server.Address, respTTL)
					}
					if previous != nil {
						pool.DefaultMessage.Put(previous)
					}
					resp.ID = originalID
					uc.ReleaseCollect(matchKey)
					return resp, winnerVerified(respTTL), nil
				}
				if sg.last == nil && sg.nonEDNS != nil && now.Sub(sg.lastRecv) > sg.collectWindow() {
					resp, respTTL := sg.pickBest()
					uc.ReleaseCollect(matchKey)
					if sg.nonEDNSSafe || sg.rejected <= 1 {
						// CNAME-bearing — served directly (no confirmation
						// re-query latency), but the CNAME shape is forgeable
						// too: the baseline only learns from corroborated
						// samples (armed baseline = continued calibration, or
						// a single datagram corroborated by silence), matching
						// the pickBest feed gate above.  Or a single clean
						// response: the empirical GFW pattern injects TWO bare
						// fakes per query, so a lone response carries no
						// injection signal.
						if hg != nil && (hg.Confident(server.Address) || sg.packets == 1) {
							hg.Feed(server.Address, respTTL)
						}
						if previous != nil {
							pool.DefaultMessage.Put(previous)
						}
						resp.ID = originalID
						return resp, winnerVerified(respTTL), nil
					}
					// Ambiguous bare single-answer non-EDNS: confirm with a
					// matching re-query before serving (pure UDP).
					if previous != nil && sameUDPAnswer(previous, resp) {
						if hg != nil {
							hg.Feed(server.Address, respTTL)
						}
						pool.DefaultMessage.Put(previous)
						resp.ID = originalID
						return resp, winnerVerified(respTTL), nil
					}
					if previous != nil {
						pool.DefaultMessage.Put(previous)
					}
					previous = resp
					if round+1 >= config.DefaultSpoofguardConfirmRounds || now.After(maxDeadline) {
						pool.DefaultMessage.Put(resp)
						return nil, false, errAmbiguousNoConfirm
					}
					break collect // re-query in the next round
				}
				if sg.last == nil && sg.nonEDNS == nil && sg.prev == nil &&
					roundRetransmits < config.DefaultUDPRetransmitCount &&
					now.Sub(roundStart) > config.DefaultUDPRetransmitInterval {
					// Fully silent round — the response datagram was likely
					// lost (or a drifting hopguard baseline rejected it).
					// Re-send the same tracking ID so a late duplicate still
					// matches this round's registration.
					roundRetransmits++
					roundStart = now
					if rtBuf := pool.AcquirePackBuf(); true {
						msg.ID = trackingID
						msg.Data = rtBuf
						rtErr := msg.Pack()
						if rtErr == nil && uc.WriteQuery(msg.Data) != nil {
							rtErr = errCollectClosed
						}
						pool.ReleasePackBuf(rtBuf) // class-capacity check inside
						msg.Data = nil
						msg.ID = originalID
						if rtErr != nil {
							if previous != nil {
								pool.DefaultMessage.Put(previous)
							}
							uc.ReleaseCollect(matchKey)
							return nil, false, rtErr
						}
					}
				}
				if now.After(maxDeadline) {
					// Classify before pickBest — it clears the winning slot.
					// Divergent-unconfirmed candidates are never safe: a
					// forger dripping varied answers under the window length
					// keeps every window alive, so the deadline is exactly
					// where the last-injected packet would win pickBest's
					// coin flip.
					safe := (sg.last != nil || sg.nonEDNSSafe || sg.rejected <= 1) && (!sg.divergentEDNS || sg.confirmed)
					resp, respTTL := sg.pickBest()
					if resp == nil {
						if previous != nil {
							pool.DefaultMessage.Put(previous)
						}
						uc.ReleaseCollect(matchKey)
						return nil, false, errNoResponse
					}
					if safe {
						if hg != nil && (hg.Confident(server.Address) || sg.packets == 1) {
							hg.Feed(server.Address, respTTL)
						}
						if previous != nil {
							pool.DefaultMessage.Put(previous)
						}
						resp.ID = originalID
						uc.ReleaseCollect(matchKey)
						return resp, winnerVerified(respTTL), nil
					}
					// Ambiguous at the deadline — never serve it.
					pool.DefaultMessage.Put(resp)
					if previous != nil {
						pool.DefaultMessage.Put(previous)
					}
					uc.ReleaseCollect(matchKey)
					return nil, false, errAmbiguous
				}
			}
		}
	}
}

// exchangeViaProxyUDP sends a DNS query over UDP through a SOCKS5 proxy
// using UDP ASSOCIATE (RFC 1928 §6).
func (c *Client) exchangeViaProxyUDP(ctx context.Context, msg *dns.Msg, addr string, proxyDialer proxy.Dialer) (*dns.Msg, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}

	pconn, err := dialProxyUDP(ctx, proxyDialer, addr, msg.Data[dns.MsgPrefixSize:])
	if err != nil {
		return nil, err
	}
	defer func() { _ = pconn.Close() }()
	// The ASSOCIATE handshake consumed the dial deadline — restore
	// ctx-bound deadlines or a lost datagram hangs ReadFrom forever.
	stop := context.AfterFunc(ctx, func() { _ = pconn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = pconn.SetDeadline(deadline)
	}

	respBuf, ok := socks5.ReadPool.Get().(*[]byte)
	if !ok {
		return nil, errors.New("socks5 read pool type error")
	}
	defer func() { clear(*respBuf); socks5.ReadPool.Put(respBuf) }()

	// Read until a datagram carrying the query ID and echoing the question
	// arrives — a stray datagram from the relay is read and discarded, never
	// served as this query's response (RFC 7766 §7 discipline).  Datagrams
	// are read at MsgPrefixSize so the delivered Msg.Data is fork-style.
	for {
		n, _, readErr := pconn.ReadFrom((*respBuf)[dns.MsgPrefixSize:])
		if readErr != nil {
			return nil, readErr
		}

		response := pool.DefaultMessage.Get()
		response.Data = (*respBuf)[:dns.MsgPrefixSize+n]
		binary.BigEndian.PutUint16(response.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		if err := response.Unpack(); err != nil {
			pool.DefaultMessage.Put(response)
			return nil, err
		}
		response.Data = nil
		// ID match guards against stale replies for a different query; a
		// matching ID with a different question is equally foreign.
		if response.ID != msg.ID || !matchQuestion(response, msg) {
			pool.DefaultMessage.Put(response)
			continue
		}
		return response, nil
	}
}

// dialProxyUDP creates a SOCKS5 UDP ASSOCIATE connection and sends the packed
// query to the remote address.
func dialProxyUDP(ctx context.Context, proxyDialer proxy.Dialer, addr string, packed []byte) (net.PacketConn, error) {
	pconn, err := proxyDialer.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}

	remoteAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		_ = pconn.Close()
		return nil, err
	}

	if _, err := pconn.WriteTo(packed, remoteAddr); err != nil {
		_ = pconn.Close()
		return nil, err
	}

	return pconn, nil
}

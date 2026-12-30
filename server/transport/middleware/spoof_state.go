// Spoofguard: the UDP multi-read response-validation state machine,
// living beside the CollectGuard driver that feeds it (the datagram
// defense state machines are middleware, not line code).  spoofguardState
// tracks EDNS-bearing candidates and applies the accept/collect/confirm
// detection logic (see docs/poc/spoofguard and AGENTS.md "Defense
// Mechanisms").

package middleware

import (
	"errors"
	"math/rand/v2"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	msgpool "zjdns/internal/pool"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// spoofguardState tracks EDNS-bearing candidates and applies detection logic
// during the multi-read loop.  Connection-agnostic — used by both raw UDP and
// SOCKS5 proxy paths.
type spoofguardState struct {
	copyBufShrinkCount   int
	prev, last           *dns.Msg
	prevAns, lastAns     int
	rejected, candidates int
	packets              int // datagrams received this query (window adaptation)
	roundStart           time.Time
	firstNonEDNSRecv     time.Time
	lastRecv             time.Time

	// nonEDNS holds a non-EDNS fallback candidate.  It is only populated
	// when no EDNS response arrived.  nonEDNSSafe marks candidates whose
	// shape GFW injection does not replicate (CNAME chains) — those can be
	// served directly; a bare single-answer A/AAAA is ambiguous and must be
	// confirmed by a matching re-query before it is served.
	nonEDNS     *dns.Msg
	nonEDNSAns  int
	nonEDNSSafe bool

	// TTL values for hopguard learning — stored per candidate.
	lastTTL, prevTTL, nonEDNSTTL uint8

	// confirmed marks that the returned candidate was corroborated by an
	// identical repeat within this round — the strongest corroboration the
	// pure-UDP path has (GFW fakes vary per packet, the real answer is
	// deterministic).  Feed sites consult it: an unarmed hopguard baseline
	// must only learn from corroborated samples.
	//
	// Corroboration prior: every confirm channel (identical repeat,
	// cross-round signature, re-query match) assumes the injector is
	// NON-deterministic — a deterministic on-path forger repeating one fake
	// answer self-corroborates and can co-feed the learning histogram 1:1
	// with real traffic.  This is the spoofguard/hopguard threat-model
	// boundary (empirical GFW shape), not a covered attacker; a
	// deterministic adversary requires stream-transport verification.
	confirmed bool

	// divergentEDNS marks that this round collected EDNS candidates whose
	// answers DISAGREE.  Equal-richness divergent candidates make pickBest
	// a coin flip (an EDNS-capable forger ties the real answer), so the
	// window path defers to cross-round confirmation instead of serving
	// the flip outright.
	divergentEDNS bool

	// copyBuf is reused across processPacket calls within a single
	// multi-read loop, eliminating per-candidate heap allocations.
	copyBuf []byte
}

// candidateSig is one divergent candidate carried across collect rounds
// for signature-intersection confirmation.
type candidateSig struct {
	msg *dns.Msg
	ttl uint8
}

// Copy-buffer shrink cadence for spoofguardState.copyBuf: after
// copyBufShrinkAfter copies, an oversized buffer (copyBufShrinkFactor× the
// working set, above copyBufShrinkMinCap) is reallocated down.
const (
	copyBufShrinkAfter  = 256
	copyBufShrinkFactor = 4
	copyBufShrinkMinCap = 512
)

// Sentinel errors for the spoofguard/hopguard collect paths — package-level
// so the per-query hot path never allocates; callers only check err == nil /
// errors.Is, so the strings carry no per-query information.  The ambiguous
// and conn-death verdicts are the contract the datagram line's fall-through
// rules pin against (a verdict must never reach the single-read pooled
// path), so they are exported.
var (
	// ErrCollectClosed: the pooled conn died mid-collect — fail closed
	// (the TCP fallback, via the fallback middleware).
	ErrCollectClosed = errors.New("pooled UDP connection closed during spoofguard collect")
	// ErrAmbiguousNoConfirm: an ambiguous candidate exhausted its
	// confirmation rounds without a match.
	ErrAmbiguousNoConfirm = errors.New("ambiguous UDP response (single-answer, no EDNS) — no matching confirmation")
	// ErrAmbiguous: an ambiguous candidate was still unconfirmed at the
	// deadline.
	ErrAmbiguous = errors.New("ambiguous UDP response (single-answer, no EDNS)")
	// ErrHopDrift: an armed hopguard baseline rejected EVERY datagram of the
	// round and the retransmit budget exhausted — the upstream's real TTL no
	// longer matches the learned fingerprint (anycast reroute, PoP change).
	// Surfaced to the TCP fallback: the query answers over TCP immediately
	// while the histogram re-learns at its own cadence, instead of burning
	// the whole budget on rounds that reject the same way.
	ErrHopDrift = errors.New("every datagram hop-rejected — upstream TTL baseline drifted")

	errNoResponse = errors.New("no UDP response received")
)

// matchQuestion is the transport-wide question-echo check.
func matchQuestion(response, query *dns.Msg) bool {
	return transport.MatchQuestion(response, query)
}

// sameUDPAnswer reports whether two candidate responses carry the same
// answer records (owner, type, and rdata; TTL ignored).  Used to confirm an
// ambiguous single-answer non-EDNS response via a matching re-query — GFW
// fakes vary per packet, while the real server's answer is deterministic.
func sameUDPAnswer(a, b *dns.Msg) bool {
	if a == nil || b == nil || len(a.Answer) != len(b.Answer) {
		return false
	}
	for i := range a.Answer {
		if !sameRRData(a.Answer[i], b.Answer[i]) {
			return false
		}
	}
	return true
}

func sameRRData(x, y dns.RR) bool {
	if x == nil || y == nil {
		return false
	}
	if !dns.EqualName(x.Header().Name, y.Header().Name) || dns.RRToType(x) != dns.RRToType(y) {
		return false
	}
	switch a := x.(type) {
	case *dns.A:
		b, ok := y.(*dns.A)
		return ok && a.A == b.A
	case *dns.AAAA:
		b, ok := y.(*dns.AAAA)
		return ok && a.AAAA == b.AAAA
	case *dns.CNAME:
		b, ok := y.(*dns.CNAME)
		return ok && a.CNAME == b.CNAME
	default:
		return false
	}
}

// collectWindow returns the silence window before returning the best
// candidate:
//   - With a sole EDNS/non-NOERROR candidate (candidates < 2, not divergent):
//     if an earlier bare non-EDNS fake arrived at least RemoteGap before this
//     EDNS reply (near-path injection already observed, remote authority
//     answered later), use PostFakeWindow (30ms); if the reply arrived past
//     RemoteRTT with no local spoof, use RemoteSingleWindow (50ms); otherwise
//     use SingleWindow (150ms) so a slower real reply can catch a fast fake.
//   - With only an ambiguous bare non-EDNS fallback (no EDNS yet), the full
//     window gives a slower real EDNS answer from an overseas authority time
//     to arrive and outrank it in round 1.
//   - Multiple EDNS candidates or multi-packet states use the full collect window.
func (s *spoofguardState) collectWindow() time.Duration {
	if s.last != nil {
		if s.candidates < 2 && !s.divergentEDNS {
			if s.rejected > 0 && !s.firstNonEDNSRecv.IsZero() && s.lastRecv.Sub(s.firstNonEDNSRecv) >= config.DefaultSpoofguardRemoteGap {
				return config.DefaultSpoofguardPostFakeWindow
			}
			if !s.roundStart.IsZero() && s.lastRecv.Sub(s.roundStart) >= config.DefaultSpoofguardRemoteRTT {
				return config.DefaultSpoofguardRemoteSingleWindow
			}
			return config.DefaultSpoofguardSingleWindow
		}
		return config.DefaultSpoofguardCollectWindow
	}
	if s.nonEDNS != nil && !s.nonEDNSSafe {
		return config.DefaultSpoofguardCollectWindow
	}
	if s.packets < 2 {
		return config.DefaultSpoofguardSingleWindow
	}
	return config.DefaultSpoofguardCollectWindow
}

// remoteArrival reports whether the last datagram arrived past
// DefaultSpoofguardRemoteRTT after the round began — the remote-authority
// arrival shape (a near-path injector fires within tens of ms of the
// query; a packet that showed up late IS the distant answer).  Feeding the
// hopguard baseline from such a serve trades the leak window against the
// clean-learning path: an on-path injector that DROPS the real answer and
// emits its forgery after the remote window produces the same shape, and
// one forged sample lands in the histogram.  That adversary already owns
// the per-query verdict (the packet is served by the same window rule the
// serving path grants — collectWindow's RemoteSingleWindow branch), so the
// hopguard baseline gains no trust the verdict did not already pay for;
// the deterministic-forger boundary stays with DNSSEC.
func (s *spoofguardState) remoteArrival() bool {
	return !s.lastRecv.IsZero() && !s.roundStart.IsZero() &&
		s.lastRecv.Sub(s.roundStart) >= config.DefaultSpoofguardRemoteRTT
}

// copyData returns a byte slice of length n holding a copy of raw[:n],
// reusing s.copyBuf to avoid per-candidate heap allocations in the
// multi-read loop.
func (s *spoofguardState) copyData(raw []byte, n int) []byte {
	if cap(s.copyBuf) < n {
		s.copyBuf = make([]byte, n)
	}
	s.copyBuf = s.copyBuf[:n]
	copy(s.copyBuf, raw[:n])
	s.copyBufShrinkCount++
	// Copy-buffer shrink cadence: after copyBufShrinkAfter copies, an oversized
	// buffer (4× the working set, ≥512 B floor) is reallocated down.
	if s.copyBufShrinkCount >= copyBufShrinkAfter && cap(s.copyBuf) > copyBufShrinkFactor*n && cap(s.copyBuf) > copyBufShrinkMinCap {
		s.copyBuf = make([]byte, n)
		copy(s.copyBuf, raw[:n])
		s.copyBufShrinkCount = 0
	}
	return s.copyBuf
}

// unpackCandidate unpacks raw[:n] into a pooled message, detaching Data
// before return; nil when the wire does not parse.  The failure path nils
// Data before Put for the same reason the success path detaches: Message.Put
// routes msg.Data into the wire pool when cap==2048, and copyBuf is
// state-owned and reused — a 2048-byte candidate that fails to parse must
// never hand that buffer to the pool (cross-owner aliasing).
func (s *spoofguardState) unpackCandidate(raw []byte, n int) *dns.Msg {
	resp := msgpool.DefaultMessage.Get()
	resp.Data = s.copyData(raw, n)
	if err := resp.Unpack(); err != nil {
		resp.Data = nil
		msgpool.DefaultMessage.Put(resp)
		return nil
	}
	resp.Data = nil
	return resp
}

// unpackMatching unpacks a candidate and drops it when it does not echo the
// query's question — a misrouted or forged datagram must never enter the
// candidate set, whatever its fast signals say.
func (s *spoofguardState) unpackMatching(raw []byte, n int, query *dns.Msg) *dns.Msg {
	resp := s.unpackCandidate(raw, n)
	if resp == nil {
		return nil
	}
	if !matchQuestion(resp, query) {
		msgpool.DefaultMessage.Put(resp)
		return nil
	}
	return resp
}

// processPacket applies EDNS-gate and fast-return checks to a single raw packet.
// Returns a response to return immediately, or nil to continue the loop.
func (s *spoofguardState) processPacket(raw []byte, n int, query *dns.Msg, addr string, ttlConfident bool, ttl uint8) *dns.Msg {
	s.packets++
	s.lastRecv = time.Now()

	// Fast signals from raw header — check first, before EDNS gate.
	// AN≥2, NS>0, or AD=1 are strong authority signals regardless of
	// whether the server supports EDNS.  raw is fork-style Msg.Data: the
	// DNS header starts at MsgPrefixSize, behind the 2-byte length prefix.
	ancount := uint16(raw[dns.MsgPrefixSize+6])<<8 | uint16(raw[dns.MsgPrefixSize+7])
	nscount := uint16(raw[dns.MsgPrefixSize+8])<<8 | uint16(raw[dns.MsgPrefixSize+9])
	ad := (raw[dns.MsgPrefixSize+3] >> 5) & 1
	rcode := int(raw[dns.MsgPrefixSize+3] & 0x0F)

	if ancount >= 2 || nscount > 0 || ad == 1 {
		resp := s.unpackMatching(raw, n, query)
		if resp == nil {
			return nil
		}
		if s.prev != nil {
			msgpool.DefaultMessage.Put(s.prev)
			s.prev = nil
		}
		if s.last != nil {
			msgpool.DefaultMessage.Put(s.last)
			s.last = nil
		}
		if s.nonEDNS != nil {
			msgpool.DefaultMessage.Put(s.nonEDNS)
			s.nonEDNS = nil
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: UDP spoofguard fast return from %s (AN=%d, NS=%d, AD=%d, rejected=%d)", addr, ancount, nscount, ad, s.rejected)
		}
		s.last = resp
		s.lastTTL = ttl
		s.lastAns = len(resp.Answer)
		return resp
	}

	// Non-NOERROR response — accepted as a real server signal.
	if rcode != dns.RcodeSuccess {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: UDP spoofguard accepted %s (real server) from %s", dns.RcodeToString[uint16(rcode)], addr)
		}
	}

	resp := s.unpackMatching(raw, n, query)
	if resp == nil {
		return nil
	}

	// Non-NOERROR responses are server verdicts, not injected answers —
	// route them straight into the EDNS-candidate handling (fast-accept on
	// TTL confidence, otherwise serve after the silence window).
	if rcode != dns.RcodeSuccess {
		return s.collectEDNSCandidate(resp, ttlConfident, ttl, addr)
	}

	// EDNS presence is determined from resp.UDPSize, not raw ARCOUNT
	// (which counts ALL additional records): this fork's Unpack removes
	// the OPT RR from Extra, folds its options into Pseudo, and sets
	// Msg.UDPSize only when an OPT was present.
	//
	// Note: even in hopguard-only mode with an armed baseline, bare non-EDNS
	// single-A replies do NOT fast-return here — a GFW injector randomizing
	// IP TTL across ~40..120 has a ~6% per-packet chance of colliding with the
	// ±2 trusted window, so gating fast-accept on EDNS (collectEDNSCandidate)
	// closes the TTL-collision bypass while keeping 0ms fast-accept for every
	// real EDNS server.
	hasEDNS := resp.UDPSize > 0
	if hasEDNS {
		// An EDNS response is a legitimate candidate, NOT a spoofguard
		// target — route it into the ambiguous EDNS-bearing handling
		// (fast-accept on TTL confidence or collect). Dropping it here
		// would discard the only response and time the query out.
		return s.collectEDNSCandidate(resp, ttlConfident, ttl, addr)
	}

	// Non-EDNS NOERROR responses (single-answer included) are the
	// low-priority fallback; legitimate authorities that do not echo
	// EDNS return exactly that shape — including every response to a
	// FORMERR-retried non-EDNS query (RFC 6891 §6.2.2).  A bare
	// single-answer A/AAAA is marked ambiguous (nonEDNSSafe=false):
	// the collect loop only serves it after a matching re-query confirms
	// it (pure-UDP consistency — GFW fakes vary per packet, the real answer
	// is deterministic); CNAME-bearing responses are safe to serve
	// directly (GFW does not inject CNAME chains).
	hasCNAME := false
	for _, rr := range resp.Answer {
		if _, ok := rr.(*dns.CNAME); ok {
			hasCNAME = true
			break
		}
	}
	s.nonEDNSSafe = hasCNAME
	if !hasCNAME && s.firstNonEDNSRecv.IsZero() {
		s.firstNonEDNSRecv = s.lastRecv
	}
	s.rejected++
	if s.nonEDNS != nil {
		msgpool.DefaultMessage.Put(s.nonEDNS)
	}
	s.nonEDNS = resp
	s.nonEDNSAns = len(resp.Answer)
	s.nonEDNSTTL = ttl
	if log.IsDebug() {
		log.Debugf("UPSTREAM: UDP spoofguard non-EDNS fallback #%d from %s, answer=%d (collecting, waiting for EDNS)", s.rejected, addr, s.nonEDNSAns)
	}
	return nil
}

// collectEDNSCandidate handles an EDNS-bearing NOERROR response: fast-accept
// when the TTL is confident, otherwise collect as an ambiguous candidate.
// Returns the response to return immediately, or nil to continue the loop.
func (s *spoofguardState) collectEDNSCandidate(resp *dns.Msg, ttlConfident bool, ttl uint8, addr string) *dns.Msg {
	if ttlConfident {
		if s.prev != nil {
			msgpool.DefaultMessage.Put(s.prev)
			s.prev = nil
		}
		if s.last != nil {
			msgpool.DefaultMessage.Put(s.last)
			s.last = nil
		}
		if s.nonEDNS != nil {
			msgpool.DefaultMessage.Put(s.nonEDNS)
			s.nonEDNS = nil
		}
		s.last = resp
		s.lastTTL = ttl
		s.lastAns = len(resp.Answer)
		if log.IsDebug() {
			log.Debugf("UPSTREAM: UDP spoofguard fast-accept from %s (EDNS, TTL trusted, answer=%d)", addr, len(resp.Answer))
		}
		return resp
	}

	s.candidates++
	// A repeated identical answer confirms the server's response — GFW
	// fakes vary per packet while the real answer is deterministic (the
	// same principle as the non-EDNS re-query confirm).  Return
	// immediately instead of waiting out the collect window; a mismatched
	// repeat keeps collecting (the candidate may still be a fake).
	if s.last != nil && sameUDPAnswer(s.last, resp) {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: UDP spoofguard confirmed by identical repeat from %s (answer=%d)", addr, len(resp.Answer))
		}
		msgpool.DefaultMessage.Put(s.last)
		if s.prev != nil {
			msgpool.DefaultMessage.Put(s.prev)
			s.prev = nil
		}
		s.last = resp
		s.lastTTL = ttl
		s.lastAns = len(resp.Answer)
		s.confirmed = true
		return resp
	}
	if s.prev != nil {
		msgpool.DefaultMessage.Put(s.prev)
	}
	if s.last != nil && !sameUDPAnswer(s.last, resp) {
		s.divergentEDNS = true
	}
	s.prevTTL = s.lastTTL
	s.prev = s.last
	s.prevAns = s.lastAns
	s.last = resp
	s.lastAns = len(resp.Answer)
	s.lastTTL = ttl
	if log.IsDebug() {
		log.Debugf("UPSTREAM: UDP spoofguard EDNS candidate #%d from %s, answer=%d (ambiguous, collecting more)", s.candidates, addr, s.lastAns)
	}
	return nil
}

// takeCandidates removes the EDNS candidate slots (prev + last), keying
// each by its answer signature — ownership of every returned message moves
// to the caller.  Used by the divergent-window path: the real answer's
// signature repeats across re-queries, a per-packet-varying forger's never
// does.  A signature collision (two candidates formatting identically)
// keeps the newer slot and returns the older message to the pool.
func (s *spoofguardState) takeCandidates() map[string]candidateSig {
	out := make(map[string]candidateSig, 2)
	for _, c := range [2]struct {
		msg *dns.Msg
		ttl uint8
	}{{s.prev, s.prevTTL}, {s.last, s.lastTTL}} {
		if c.msg != nil {
			key := answerSignature(c.msg)
			if old, ok := out[key]; ok {
				msgpool.DefaultMessage.Put(old.msg)
			}
			out[key] = candidateSig{msg: c.msg, ttl: c.ttl}
		}
	}
	s.prev, s.last = nil, nil
	return out
}

// answerSignature formats a candidate's answer section into a comparable
// string (owner, type, TTL, rdata — rr.String() includes the TTL; an
// authority serving constant TTLs yields stable signatures, a
// per-query-decrementing one never intersects and fail-closes to the TCP
// upgrade).  Only called on divergent rounds under active injection; the
// formatting cost is irrelevant there.
func answerSignature(m *dns.Msg) string {
	var b strings.Builder
	for _, rr := range m.Answer {
		b.WriteString(rr.String())
		b.WriteByte('|')
	}
	return b.String()
}

// pickBest returns the best candidate together with its TTL, taking
// ownership of the winner: the winning slot is cleared and the losers are
// returned to the pool, so the caller holds the only remaining reference to
// the returned message.  EDNS-bearing candidates are always preferred; the
// non-EDNS fallback is only used when no EDNS response arrived (e.g.
// authoritative servers that don't echo EDNS).  The fallback is served
// only after the collect window so a second (EDNS) candidate gets a chance to
// outrank it.
func (s *spoofguardState) pickBest() (best *dns.Msg, ttl uint8) {
	// No EDNS candidate — fall back to the non-EDNS slot (processPacket
	// routes fast-accept multi-answer shapes out earlier; what lands here
	// is CNAME-bearing, or a bare single answer held for the
	// re-query confirm).
	if s.last == nil {
		if s.nonEDNS == nil {
			return nil, 0
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: spoofguard fell back to non-EDNS candidate (ans=%d, collected=%d)", s.nonEDNSAns, s.rejected)
		}
		resp, ttl := s.nonEDNS, s.nonEDNSTTL
		s.nonEDNS = nil
		return resp, ttl
	}
	// EDNS candidates exist — prefer them.  Discard non-EDNS fallback.
	if s.nonEDNS != nil {
		msgpool.DefaultMessage.Put(s.nonEDNS)
		s.nonEDNS = nil
	}
	if s.prev == nil {
		resp, ttl := s.last, s.lastTTL
		s.last = nil
		return resp, ttl
	}
	if s.lastAns == 1 && s.prevAns > 1 {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: spoofguard chose richer prev (ans=%d) over tail (ans=%d)", s.prevAns, s.lastAns)
		}
		msgpool.DefaultMessage.Put(s.last)
		s.last = nil
		resp, ttl := s.prev, s.prevTTL
		s.prev = nil
		return resp, ttl
	}
	if s.prevAns == 1 && s.lastAns > 1 {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: spoofguard chose richer tail (ans=%d) over prev (ans=%d)", s.lastAns, s.prevAns)
		}
		msgpool.DefaultMessage.Put(s.prev)
		s.prev = nil
		resp, ttl := s.last, s.lastTTL
		s.last = nil
		return resp, ttl
	}
	// Equal answer count: pick randomly to avoid deterministic tail-win
	// that a GFW attacker can exploit by delaying their fake response.
	if rand.IntN(2) == 0 { //nolint:gosec // G404: tie-breaking — not cryptographic
		if log.IsDebug() {
			log.Debugf("UPSTREAM: spoofguard chose prev (ans=%d, same richness, random)", s.prevAns)
		}
		msgpool.DefaultMessage.Put(s.last)
		s.last = nil
		resp, ttl := s.prev, s.prevTTL
		s.prev = nil
		return resp, ttl
	}
	if log.IsDebug() {
		log.Debugf("UPSTREAM: spoofguard chose tail (ans=%d, same richness, random)", s.lastAns)
	}
	msgpool.DefaultMessage.Put(s.prev)
	s.prev = nil
	resp, ttl := s.last, s.lastTTL
	s.last = nil
	return resp, ttl
}

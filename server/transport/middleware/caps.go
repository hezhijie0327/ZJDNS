// Capsguard (draft-vixie-dnsext-dns0x20) as a message-level Middleware:
// per-query case randomization (§5.1), echo verification (§5.5), one
// unrandomized retry (§6.4), and the per-address downgrade window.  The
// middleware wraps any line; with the capsguard defense flag unset it
// passes through untouched.

package middleware

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/defense"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
	msgpool "zjdns/internal/pool"
)

// downgradeStat tracks one upstream address's 0x20 mismatch history.
// Stored by pointer — the counter update runs under mu; disabledUntil is
// atomic (UnixNano) because the hot path reads it without the mutex.
type downgradeStat struct {
	mu            sync.Mutex
	mismatches    int
	disabledUntil atomic.Int64
}

// CapsGuard is the 0x20 defense middleware.
type CapsGuard struct {
	next transport.Transport

	// mismatches counts echo mismatches for sampled-Debug logging
	// (config.DefaultCapsGuardMismatchLogEvery) — the mismatch path is
	// attacker-triggerable, so it must not log per query.
	mismatches atomic.Uint64

	// downgrades tracks per-address 0x20 mismatch counts: once an address
	// exceeds DefaultCapsGuardDowngradeAfter mismatches, randomisation is
	// skipped for it outright for DefaultCapsGuardRetryAfter — an on-path
	// echo-forger otherwise doubles our outbound queries per attempt
	// (randomised query + unrandomised retry, every query).
	downgrades *lrumap.Map[string, *downgradeStat]
}

// NewCapsGuard composes the 0x20 defense around a line.
func NewCapsGuard(next transport.Transport) *CapsGuard {
	return &CapsGuard{
		next:       next,
		downgrades: lrumap.New[string, *downgradeStat](config.DefaultCapsGuardDowngradeMapCapacity),
	}
}

// Unwrap exposes the wrapped line: capability walks (transport.WarmerFor)
// recover the line's own interfaces past the defense composition.
func (g *CapsGuard) Unwrap() transport.Transport { return g.next }

// capsDisabled reports whether 0x20 randomisation is currently skipped for
// addr (too many echo mismatches within the retry window).  The
// address-level downgrade state is shared across all queries.
func (m *CapsGuard) capsDisabled(addr string) bool {
	if m.downgrades == nil {
		return false
	}
	st, ok := m.downgrades.Get(addr)
	return ok && st != nil && time.Now().UnixNano() < st.disabledUntil.Load()
}

// noteCapsSuccess resets the consecutive-mismatch counter after a
// successful 0x20 echo (draft §6.4 — the downgrade tracks current, not
// lifetime, behaviour).
func (m *CapsGuard) noteCapsSuccess(addr string) {
	if m.downgrades == nil {
		return
	}
	if st, ok := m.downgrades.Get(addr); ok && st != nil {
		st.mu.Lock()
		st.mismatches = 0
		st.mu.Unlock()
	}
}

// noteCapsMismatch records one 0x20 echo mismatch for addr and reports
// whether this mismatch crossed the downgrade threshold.  The stat is a
// pointer keyed in the LRU: the read-modify-write runs under the stat's own
// mutex, so concurrent mismatches for one address cannot lose increments
// (lrumap.Get returns a value copy).
func (m *CapsGuard) noteCapsMismatch(addr string) bool {
	if m.downgrades == nil {
		return false
	}
	st, _ := m.downgrades.Get(addr)
	if st == nil {
		st, _ = m.downgrades.LoadOrStore(addr, new(downgradeStat))
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.mismatches++
	if st.mismatches >= config.DefaultCapsGuardDowngradeAfter {
		st.mismatches = 0
		st.disabledUntil.Store(time.Now().Add(config.DefaultCapsGuardRetryAfter).UnixNano())
		return true
	}
	return false
}

// Exchange performs one exchange under the 0x20 discipline: the question
// name is case-randomized, a legitimate response must echo it byte-for-byte
// (one extra bit of transaction entropy per ASCII letter, RFC 4343 §3), and
// a mismatching response is discarded and the query retried once with the
// original case (§6.4 fallback; the retry's security equals the
// pre-CapsGuard baseline).
func (m *CapsGuard) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	msg, server := q.Msg, q.Server

	original := ""
	if len(msg.Question) > 0 {
		original = msg.Question[0].Header().Name
	}

	// Randomization: flip the case bit of every ASCII letter in the
	// question name.  The randomized bytes never outlive this message —
	// the caller packs and sends it, and cached responses are rebuilt from
	// the canonical qname — so no random case can leak into the cache or
	// later responses (draft §5.4).
	//
	// The question RR is copied before mutating its header: the fan-out
	// callers (forward.go / nameserver.go) append the SAME RR interface to
	// every worker's message, so all upstreams share one *Header — mutating
	// it in place would let concurrent queries overwrite each other's
	// randomized (or original) name.  The copy is an RFC3597 — the question
	// section is name+type+class on the wire, so no type-specific
	// constructor exists for every qtype and the TypeToRR lookup this
	// replaces silently skipped randomization for client-issued private-use
	// qtypes (same construction SetQuestionAny falls back to).
	randomized := false
	var randName string
	qtype := uint16(0)
	if server.HasDefense(config.DefenseCapsguard) && original != "" && !m.capsDisabled(server.Address) {
		qtype = dns.RRToType(msg.Question[0])
		randName = defense.RandomizeCase(original)
		if randName != original {
			qd := msg.Question[0]
			msg.Question[0] = &dns.RFC3597{
				Hdr:    dns.Header{Name: randName, Class: qd.Header().Class},
				RRType: qtype,
			}
			randomized = true
		}
	}

	if randomized {
		defer func() {
			// The caller may re-send msg (MQTYPE optionless retry, the next
			// raced upstream): the randomized name must not outlive this
			// call, or the next Exchange captures it as the original.
			msg.Question[0].Header().Name = original
		}()
	}

	resp, err := m.next.Exchange(ctx, q)

	// Draft §6.4 semantics: only CONSECUTIVE mismatches count — a
	// successful echo resets the per-address counter, so an intermittent
	// case-rewriting middlebox (1 mismatch per N queries) cannot accumulate
	// mismatches into a downgrade.
	if randomized && err == nil && resp != nil && resp.Msg != nil &&
		len(resp.Msg.Question) > 0 &&
		resp.Msg.Question[0].Header().Name == randName {
		m.noteCapsSuccess(server.Address)
	}

	// Echo verification (§5.5): when the QID/type/class all match but the
	// echoed question differs from the randomized name, the response is not
	// ours — discard it and retry once with the original case (§6.4).
	// PTR (reverse) queries are exempt from the check: some middleboxes
	// (Cisco DNS guard) rewrite the case of reverse-lookup qnames, which
	// would trigger a spurious mismatch on every reverse query (mirrors
	// unbound's PTR exemption in serviced_query_callback).
	if randomized && qtype != dns.TypePTR && err == nil && resp != nil && resp.Msg != nil &&
		len(resp.Msg.Question) > 0 &&
		resp.Msg.Question[0].Header().Name != randName {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: %s did not echo the 0x20-cased question for %s — retrying with the original case", server.Address, original)
		}
		// The mismatch path is attacker-triggerable — Debug only: a loaded
		// recursive walk against non-0x20-compliant authorities would
		// otherwise log per upstream (the sampled Debug keeps mismatches
		// observable for operations, draft-vixie-dnsext-dns0x20-00 §5.3).
		if n := m.mismatches.Add(1); n%config.DefaultCapsGuardMismatchLogEvery == 1 {
			if log.IsDebug() {
				log.Debugf("SECURITY: upstream %s does not echo 0x20-cased questions (mismatch #%d, e.g. %s) — unrandomized retries serve as fallback", server.Address, n, original)
			}
		}
		if m.noteCapsMismatch(server.Address) {
			if log.IsDebug() {
				log.Debugf("SECURITY: upstream %s exceeded %d 0x20 mismatches — skipping randomisation for %s (no per-query retry doubling)", server.Address, config.DefaultCapsGuardDowngradeAfter, config.DefaultCapsGuardRetryAfter)
			}
		}
		msgpool.DefaultMessage.Put(resp.Msg)
		// msg.Question[0] is this call's private copy — safe to restore.
		msg.Question[0].Header().Name = original
		resp, err = m.next.Exchange(ctx, q)
	}

	return resp, err
}

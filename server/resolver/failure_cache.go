// RFC 9520 negative caching of DNS resolution failures: a bounded in-memory
// LRU keyed by (qname, qtype, qclass) that short-circuits repeated queries
// for names that just failed to resolve.
//
// RFC 9520 §3.2: resolvers MUST implement a cache for resolution failures —
// when an incoming query matches a cached failure, no corresponding outgoing
// queries are sent until the entry expires (the short-circuit here returns
// before the walk / upstream race starts).  Entries live between the 1s
// minimum and the 5-minute cap, with exponential TTL growth for persistent
// failures (§3.2 backoff SHOULD).  DNSSEC validation failures are cached like
// any other failure (§3.4); the DNSSEC EDE code rides along and surfaces via
// the middleware's RFC 8914 response path.
//
// RFC 6840 §3.1: DNSSEC validation failures additionally carry the identity
// of the failure — the signer zone (RRSIG Signer Name) and the failing key
// tag — and a cached DNSSEC failure only short-circuits while that zone/key
// context still matches the resolver's current trust state.  A failure of
// one DNSKEY or signer must not penalize a query whose validation context
// differs (key rollover, re-delegation): such queries resolve normally, and
// the entry is only replaced when the new failure is recorded.
//
// Scope: only ECS-less queries are cached and served — the same qname under
// a different ECS may resolve where another failed, and ECS-carrying queries
// are a minority.  Resource-exhaustion bound (§5): fixed LRU capacity, one
// entry per (qname, qtype, qclass).
package resolver

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// failureKey identifies one failed resolution.  The name is stored
// canonicalized so case-variant queries share the entry.
type failureKey struct {
	qname  string
	qtype  uint16
	qclass uint16
}

// failureEntry is one cached resolution failure.  ttl grows exponentially
// with attempt while the failure persists; ede carries the DNSSEC EDE code
// (0 when the failure was not a DNSSEC validation failure).
//
// signer/keyTag record the RFC 6840 §3.1 validation-failure identity for
// DNSSEC failures (both empty/zero otherwise): the canonical RRSIG signer
// zone and the failing key tag.  zoneHadKeys snapshots whether the signer
// zone had a cached verified key set at record time — the context a
// key-tag-less failure (missing RRSIGs, zone-level bogus) is measured
// against on later lookups.
type failureEntry struct {
	ts      int64 // log.NowUnix() at record time
	ttl     int   // seconds
	ede     uint16
	attempt int // backoff step — grown on each re-failure after expiry
	signer  string
	keyTag  uint16
	// zoneHadKeys is only meaningful for signer != "" entries.
	zoneHadKeys bool
}

// ErrCachedResolutionFailure marks a SERVFAIL served from the RFC 9520
// failure cache (wrapped with the question for the log path).
var ErrCachedResolutionFailure = errors.New("cached resolution failure")

// fresh reports whether the entry has not yet expired (lazy expiry on read).
func (e *failureEntry) fresh() bool {
	return e.ts+int64(e.ttl) > log.NowUnix()
}

// newFailureLRU builds the bounded failure LRU (RFC 9520 §5: fixed capacity
// bounds the memory devoted to failure caching).  Sharded: the cache sits on
// every query's entry and exit (lookup / record / reset), so a single mutex
// would serialise the miss path across cores.
func newFailureLRU() *lrumap.Map[failureKey, *failureEntry] {
	return lrumap.NewSharded[failureKey, *failureEntry](config.DefaultResolutionFailureCache)
}

// failureContextMatches reports whether a DNSSEC failure identity recorded
// on an entry (RFC 6840 §3.1) still describes the resolver's current trust
// context.  A tagged failure applies only while the signer zone's cached
// verified key set still contains that key tag — after a rollover or a
// re-delegation the context differs and the query must resolve normally.
// A key-tag-less failure (missing RRSIGs, zone-level bogus) is attributed to
// the zone: it applies while the zone's key-set presence is unchanged.
// Non-DNSSEC entries (signer == "") always match — plain RFC 9520 entries.
func (r *Resolver) failureContextMatches(e *failureEntry) bool {
	if e.signer == "" {
		return true
	}
	if r.validator == nil || r.validator.Crypto == nil {
		return false
	}
	keys := r.validator.Crypto.ZoneKeys(e.signer)
	if e.keyTag == 0 {
		return (len(keys) > 0) == e.zoneHadKeys
	}
	return slices.ContainsFunc(keys, func(k *dns.DNSKEY) bool { return k.KeyTag() == e.keyTag })
}

// lookupCachedFailure returns a QueryResult for a still-fresh cached failure
// of this question, or nil on miss.  The result carries the sentinel error so
// the middleware's error path serves SERVFAIL with the recorded DNSSEC EDE.
func (r *Resolver) lookupCachedFailure(question Question) *QueryResult {
	if r.failures == nil {
		return nil
	}
	e, ok := r.failures.Get(failureKey{
		qname:  dnsutil.Canonical(dnsutil.Fqdn(question.Name)),
		qtype:  question.Qtype,
		qclass: question.Qclass,
	})
	if !ok || !e.fresh() {
		return nil
	}
	// RFC 4035 §5.5: a cached DNSSEC validation failure must not short-circuit
	// a Checking-Disabled (CD=1) query — the client explicitly asked for the
	// full unvalidated response.
	if question.CD && e.ede != 0 {
		return nil
	}
	// RFC 6840 §3.1: a DNSSEC bad-cache entry applies only within the
	// (zone, key) context that failed — a changed trust context re-resolves.
	if !r.failureContextMatches(e) {
		if log.IsDebug() {
			log.Debugf("RESOLVER: RFC 6840 §3.1 cached failure context changed for %s %s (signer=%s, key_tag=%d) — re-resolving",
				question.Name, dns.TypeToString[question.Qtype], e.signer, e.keyTag)
		}
		return nil
	}
	if log.IsDebug() {
		log.Debugf("RESOLVER: RFC 9520 cached failure hit for %s %s (ttl_remaining=%ds, ede=%d)",
			question.Name, dns.TypeToString[question.Qtype], e.ts+int64(e.ttl)-log.NowUnix(), e.ede)
	}
	return &QueryResult{
		Cacheable: true,
		Err: fmt.Errorf("%w: %s %s", ErrCachedResolutionFailure,
			question.Name, dns.TypeToString[question.Qtype]),
		DNSSECEDE: e.ede,
	}
}

// resetFailure drops a cached failure after a successful resolution so the
// next failure of the same question starts the backoff from step 0 again.
func (r *Resolver) resetFailure(question Question) {
	if r.failures == nil {
		return
	}
	r.failures.Delete(failureKey{
		qname:  dnsutil.Canonical(dnsutil.Fqdn(question.Name)),
		qtype:  question.Qtype,
		qclass: question.Qclass,
	})
}

// recordFailure stores a resolution failure with exponential TTL growth:
// 5s on the first failure, doubled per repeated failure of the same
// question, capped at DefaultResolutionFailureMaxTTL (RFC 9520 §3.2).
// Client-side cancellations and policy refusals are not failures of the
// resolution itself and are never recorded.
//
// DNSSEC failures (DNSSECEDE set with a signer) additionally record the
// RFC 6840 §3.1 identity — signer zone and failing key tag — and the
// backoff only grows when the SAME identity fails again: an unrelated
// (zone, key) failure is a fresh entry state, not a persistent-failure
// repeat.  Size bounds are unaffected: one entry per question.
func (r *Resolver) recordFailure(question Question, qr *QueryResult) {
	if r.failures == nil {
		return
	}
	if errors.Is(qr.Err, ErrCachedResolutionFailure) ||
		errors.Is(qr.Err, ErrCIDRFilterRefused) ||
		errors.Is(qr.Err, context.Canceled) ||
		errors.Is(qr.Err, context.DeadlineExceeded) {
		return
	}

	// RFC 6840 §3.1 identity: only DNSSEC-classified failures with a known
	// signer carry it; everything else stays a plain qname-level entry.
	signer, keyTag := "", uint16(0)
	zoneHadKeys := false
	if qr.DNSSECEDE != 0 && qr.DNSSECSigner != "" {
		signer = dnsutil.Canonical(dnsutil.Fqdn(qr.DNSSECSigner))
		keyTag = qr.DNSSECKeyTag
		if r.validator != nil && r.validator.Crypto != nil {
			zoneHadKeys = len(r.validator.Crypto.ZoneKeys(signer)) > 0
		}
	}

	key := failureKey{
		qname:  dnsutil.Canonical(dnsutil.Fqdn(question.Name)),
		qtype:  question.Qtype,
		qclass: question.Qclass,
	}
	attempt := 0
	if prev, ok := r.failures.Get(key); ok && prev.signer == signer && prev.keyTag == keyTag {
		// Same failure context — the exponential backoff tracks repeats of
		// THIS (question, zone, key) failure (RFC 6840 §3.1 granularity).
		attempt = min(prev.attempt+1, config.DefaultResolutionFailureMaxStep)
	}
	ttl := min(config.DefaultResolutionFailureTTL<<attempt, config.DefaultResolutionFailureMaxTTL)
	r.failures.Set(key, &failureEntry{
		ts:          log.NowUnix(),
		ttl:         int(ttl.Seconds()),
		ede:         qr.DNSSECEDE,
		attempt:     attempt,
		signer:      signer,
		keyTag:      keyTag,
		zoneHadKeys: zoneHadKeys,
	})
	if log.IsDebug() {
		log.Debugf("RESOLVER: RFC 9520 caching failure for %s %s (ttl=%ds, attempt=%d, ede=%d, signer=%s, key_tag=%d)",
			question.Name, dns.TypeToString[question.Qtype], int(ttl.Seconds()), attempt, qr.DNSSECEDE, signer, keyTag)
	}
}

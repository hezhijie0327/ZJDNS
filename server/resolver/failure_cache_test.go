package resolver

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// countingErrClient fails every query and counts the calls — the RFC 9520
// short-circuit is verified by a stalled call counter after a cached failure.
type countingErrClient struct {
	calls atomic.Int64
}

func (c *countingErrClient) ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result {
	c.calls.Add(1)
	return &transport.Result{Error: errors.New("upstream down")}
}

// newFailureCacheResolver wires a Resolver whose upstream always fails, with
// a real cache store (New() requires one) and a live failure LRU.
func newFailureCacheResolver(t *testing.T, client UpstreamClient) *Resolver {
	t.Helper()
	r := newTestResolver(client)
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	r.cache = store
	r.failures = newFailureLRU()
	return r
}

// TestFailureCache_ShortCircuitsUpstream verifies the RFC 9520 §3.2 core
// requirement: while a failure entry is fresh, no corresponding outgoing
// query is issued at all.
func TestFailureCache_ShortCircuitsUpstream(t *testing.T) {
	client := &countingErrClient{}
	r := newFailureCacheResolver(t, client)
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
	q := Question{Name: "dead.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	for range 3 {
		qr := r.Query(t.Context(), q, nil)
		if qr.Err == nil {
			t.Fatal("expected failure result")
		}
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("upstream called %d times, want 1 (RFC 9520: no outgoing query on cached failure)", got)
	}
	// Case-variant queries share the canonicalized entry.
	qr := r.Query(t.Context(), Question{Name: "DEAD.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if !errors.Is(qr.Err, ErrCachedResolutionFailure) {
		t.Fatalf("case-variant query not served from cache: %v", qr.Err)
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("upstream called %d times after case-variant hit, want 1", got)
	}
}

// TestFailureCache_BackoffAndCap verifies the exponential TTL growth on
// repeated failures and the RFC 9520 5-minute hard cap.
func TestFailureCache_BackoffAndCap(t *testing.T) {
	r := newFailureCacheResolver(t, &countingErrClient{})
	q := Question{Name: "flaky.example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	key := failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass}

	wantTTLs := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second}
	for i, want := range wantTTLs {
		if e, ok := r.failures.Get(key); ok {
			e.ts -= int64(e.ttl) // force-expire so the re-failure grows the backoff
		}
		r.recordFailure(q, &QueryResult{Err: errors.New("upstream down")})
		e, ok := r.failures.Get(key)
		if !ok {
			t.Fatalf("step %d: no failure entry recorded", i)
		}
		if got := time.Duration(e.ttl) * time.Second; got != want {
			t.Fatalf("step %d: ttl=%v, want %v", i, got, want)
		}
	}
	// Walk the backoff to the shift cap — the entry TTL must clamp at 5min.
	for range 10 {
		if e, ok := r.failures.Get(key); ok {
			e.ts -= int64(e.ttl)
		}
		r.recordFailure(q, &QueryResult{Err: errors.New("upstream down")})
	}
	e, _ := r.failures.Get(key)
	if got := time.Duration(e.ttl) * time.Second; got != config.DefaultResolutionFailureMaxTTL {
		t.Fatalf("capped ttl=%v, want %v", got, config.DefaultResolutionFailureMaxTTL)
	}
}

// TestFailureCache_ExpiryRequeries verifies that an expired entry lets the
// resolver query upstream again (the cache never outlives its TTL).
func TestFailureCache_ExpiryRequeries(t *testing.T) {
	client := &countingErrClient{}
	r := newFailureCacheResolver(t, client)
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
	q := Question{Name: "recovering.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	if qr := r.Query(t.Context(), q, nil); qr.Err == nil {
		t.Fatal("expected failure")
	}
	if qr := r.Query(t.Context(), q, nil); !errors.Is(qr.Err, ErrCachedResolutionFailure) {
		t.Fatalf("expected cached failure, got %v", qr.Err)
	}
	// Force-expire: the next query must reach the upstream again.
	e, ok := r.failures.Get(failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass})
	if !ok {
		t.Fatal("no entry")
	}
	e.ts -= int64(e.ttl)
	if qr := r.Query(t.Context(), q, nil); errors.Is(qr.Err, ErrCachedResolutionFailure) {
		t.Fatal("expired entry still short-circuiting")
	}
	if got := client.calls.Load(); got != 2 {
		t.Fatalf("upstream called %d times, want 2 after expiry", got)
	}
}

// TestFailureCache_NonFailureErrorsNotRecorded verifies that policy refusals
// and client-side cancellations do not poison the cache.
func TestFailureCache_NonFailureErrorsNotRecorded(t *testing.T) {
	r := newFailureCacheResolver(t, &countingErrClient{})
	q := Question{Name: "policy.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	r.recordFailure(q, &QueryResult{Err: ErrCIDRFilterRefused})
	r.recordFailure(q, &QueryResult{Err: context.Canceled})
	r.recordFailure(q, &QueryResult{Err: context.DeadlineExceeded})
	if _, ok := r.failures.Get(failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass}); ok {
		t.Fatal("policy/cancellation errors must not be recorded")
	}
}

// TestFailureCache_ECSQueriesBypass verifies that ECS-carrying queries neither
// serve cached failures nor record their own.
func TestFailureCache_ECSQueriesBypass(t *testing.T) {
	client := &countingErrClient{}
	r := newFailureCacheResolver(t, client)
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
	q := Question{Name: "geo.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	ecs := &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: []byte{192, 0, 2, 0}}

	if qr := r.Query(t.Context(), q, ecs); qr.Err == nil || errors.Is(qr.Err, ErrCachedResolutionFailure) {
		t.Fatalf("expected uncached failure, got %v", qr.Err)
	}
	if _, ok := r.failures.Get(failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass}); ok {
		t.Fatal("ECS query failure must not be recorded")
	}
	// Seed a failure via an ECS-less query, then confirm the ECS query
	// still reaches transport.
	r.recordFailure(q, &QueryResult{Err: errors.New("zone down"), DNSSECEDE: dns.ExtendedErrorDNSBogus})
	before := client.calls.Load()
	if qr := r.Query(t.Context(), q, ecs); qr == nil || errors.Is(qr.Err, ErrCachedResolutionFailure) {
		t.Fatal("ECS query must bypass the failure cache")
	}
	if client.calls.Load() != before+1 {
		t.Fatal("ECS query was short-circuited by the failure cache")
	}
}

// TestFailureCache_EDECarried verifies that the recorded DNSSEC EDE code
// surfaces on the cached-failure result (RFC 9520 §3.4 + RFC 8914).
func TestFailureCache_EDECarried(t *testing.T) {
	r := newFailureCacheResolver(t, &countingErrClient{})
	q := Question{Name: "bogus.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	r.recordFailure(q, &QueryResult{Err: errors.New("DNSSEC bogus"), DNSSECEDE: dns.ExtendedErrorDNSBogus})

	qr := r.lookupCachedFailure(q)
	if qr == nil {
		t.Fatal("expected cached failure")
	}
	if qr.DNSSECEDE != dns.ExtendedErrorDNSBogus {
		t.Fatalf("DNSSECEDE=%d, want %d", qr.DNSSECEDE, dns.ExtendedErrorDNSBogus)
	}
}

// TestFailureCache_LRUBound verifies the capacity bound (RFC 9520 §5
// resource-exhaustion mitigation).
func TestFailureCache_LRUBound(t *testing.T) {
	r := newFailureCacheResolver(t, &countingErrClient{})
	for i := range config.DefaultResolutionFailureCache + 64 {
		q := Question{Name: "q" + strconv.Itoa(i) + ".example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
		r.recordFailure(q, &QueryResult{Err: errors.New("down")})
	}
	if r.failures.Len() > config.DefaultResolutionFailureCache {
		t.Fatalf("failure cache grew to %d, cap is %d", r.failures.Len(), config.DefaultResolutionFailureCache)
	}
}

// ── RFC 6840 §3.1: DNSSEC failures carry (zone, key) identity ────────────────

// newIdentityCacheResolver wires a failure cache whose crypto validator owns
// a real zone-key cache — the trust context the RFC 6840 §3.1 applicability
// gate measures entries against.
func newIdentityCacheResolver(t *testing.T) *Resolver {
	t.Helper()
	r := newFailureCacheResolver(t, &countingErrClient{})
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	r.validator = &Validator{Crypto: dnssec.NewCryptoValidator(store)}
	return r
}

// seedZoneKeys caches a freshly generated (unverified — tag computation only)
// key for zone, mirroring what a walk leaves behind via CacheZoneKeys.
func seedZoneKeys(t *testing.T, r *Resolver, zone string) *dns.DNSKEY {
	t.Helper()
	key, _ := genTestKey(zone, dns.FlagZONE)
	r.validator.Crypto.CacheZoneKeys(zone, []*dns.DNSKEY{key}, nil)
	return key
}

// TestFailureCache_DNSSECIdentity_SameZoneKeyShortCircuits pins the RFC 6840
// §3.1 core: a DNSSEC failure attributed to (zone A, key K1) still
// short-circuits while the resolver's trust context for zone A still
// presents key K1.
func TestFailureCache_DNSSECIdentity_SameZoneKeyShortCircuits(t *testing.T) {
	r := newIdentityCacheResolver(t)
	q := Question{Name: "bogus.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	key := seedZoneKeys(t, r, "a.example.test.")

	r.recordFailure(q, &QueryResult{
		Err:          errors.New("DNSSEC validation failed: bogus"),
		DNSSECEDE:    dns.ExtendedErrorDNSBogus,
		DNSSECSigner: "a.example.test.",
		DNSSECKeyTag: key.KeyTag(),
	})

	if qr := r.lookupCachedFailure(q); qr == nil {
		t.Fatal("same (zone, key) failure must short-circuit (RFC 6840 §3.1)")
	}
}

// TestFailureCache_DNSSECIdentity_KeyRolloverRequeries pins the deviation
// fix: after the signer zone's key set changes (rollover — K1 replaced by
// K2), the recorded failure must NOT short-circuit a query whose failing
// context is the new key.
func TestFailureCache_DNSSECIdentity_KeyRolloverRequeries(t *testing.T) {
	r := newIdentityCacheResolver(t)
	q := Question{Name: "bogus.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	oldKey := seedZoneKeys(t, r, "a.example.test.")
	r.recordFailure(q, &QueryResult{
		Err:          errors.New("DNSSEC validation failed: bogus"),
		DNSSECEDE:    dns.ExtendedErrorDNSBogus,
		DNSSECSigner: "a.example.test.",
		DNSSECKeyTag: oldKey.KeyTag(),
	})

	// Rollover: the zone now presents a different key set.
	_ = seedZoneKeys(t, r, "a.example.test.")
	if qr := r.lookupCachedFailure(q); qr != nil {
		t.Fatal("failure of key K1 must not short-circuit a query whose context is key K2 (RFC 6840 §3.1)")
	}
}

// TestFailureCache_DNSSECIdentity_UnrelatedZoneRequeries pins the zone half
// of the granularity: a failure attributed to zone B does not apply to a
// query whose trust context is zone B's absent key state, and starts
// applying once the zone's context matches.
func TestFailureCache_DNSSECIdentity_UnrelatedZoneRequeries(t *testing.T) {
	r := newIdentityCacheResolver(t)
	q := Question{Name: "other.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	// Failure in zone B, no key context recorded for B yet: the entry does
	// not apply to the current (empty) trust context of B.
	keyB, _ := genTestKey("b.example.test.", dns.FlagZONE)
	r.recordFailure(q, &QueryResult{
		Err:          errors.New("DNSSEC validation failed: bogus"),
		DNSSECEDE:    dns.ExtendedErrorDNSBogus,
		DNSSECSigner: "b.example.test.",
		DNSSECKeyTag: keyB.KeyTag(),
	})
	if qr := r.lookupCachedFailure(q); qr != nil {
		t.Fatal("failure keyed to zone B must not short-circuit while zone B has no cached keys")
	}

	// Zone B's walk caches its verified keys — the failing context is now
	// the live one, and the entry applies again.
	r.validator.Crypto.CacheZoneKeys("b.example.test.", []*dns.DNSKEY{keyB}, nil)
	if qr := r.lookupCachedFailure(q); qr == nil {
		t.Fatal("same (zone, key) entry must short-circuit once the zone's key set matches")
	}
}

// TestFailureCache_DNSSECIdentity_ZoneLevel pins the key-tag-less DNSSEC
// failure (missing RRSIGs / zone-level bogus): the identity is the zone, and
// the entry applies while the zone's key-set presence is unchanged.
func TestFailureCache_DNSSECIdentity_ZoneLevel(t *testing.T) {
	r := newIdentityCacheResolver(t)
	q := Question{Name: "unsigned-rr.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	// Missing-RRSIG failure with the zone's keys cached at record time.
	seedZoneKeys(t, r, "c.example.test.")
	r.recordFailure(q, &QueryResult{
		Err:          errors.New("missing RRSIG"),
		DNSSECEDE:    dns.ExtendedErrorRRSIGsMissing,
		DNSSECSigner: "c.example.test.",
	})
	if qr := r.lookupCachedFailure(q); qr == nil {
		t.Fatal("zone-level failure applies while the zone's key-set presence is unchanged")
	}
}

// TestFailureCache_BackoffResetsOnDifferentIdentity pins the RFC 6840 §3.1
// backoff rule: the exponential growth tracks repeats of the SAME (zone,
// key) failure — an unrelated failure restarts from step 0 instead of
// inheriting the unrelated entry's backoff.
func TestFailureCache_BackoffResetsOnDifferentIdentity(t *testing.T) {
	r := newIdentityCacheResolver(t)
	q := Question{Name: "flaky-bogus.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	key := seedZoneKeys(t, r, "a.example.test.")
	other, _ := genTestKey("z.example.test.", dns.FlagZONE)

	bogusA := &QueryResult{Err: errors.New("bogus"), DNSSECEDE: dns.ExtendedErrorDNSBogus, DNSSECSigner: "a.example.test.", DNSSECKeyTag: key.KeyTag()}
	bogusZ := &QueryResult{Err: errors.New("bogus"), DNSSECEDE: dns.ExtendedErrorDNSBogus, DNSSECSigner: "z.example.test.", DNSSECKeyTag: other.KeyTag()}

	r.recordFailure(q, bogusA)
	r.recordFailure(q, bogusA)
	e, _ := r.failures.Get(failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass})
	if e.attempt != 1 {
		t.Fatalf("attempt = %d after two same-identity failures, want 1", e.attempt)
	}

	// A different (zone, key) fails the same question: fresh failure, step 0.
	r.recordFailure(q, bogusZ)
	e, _ = r.failures.Get(failureKey{qname: q.Name, qtype: q.Qtype, qclass: q.Qclass})
	if e.attempt != 0 {
		t.Fatalf("attempt = %d after an unrelated failure, want 0 (RFC 6840 §3.1: unrelated failures are not repeats)", e.attempt)
	}
	if e.signer != "z.example.test." || e.keyTag != other.KeyTag() {
		t.Fatalf("entry identity = (%s, %d), want the new failure's (z.example.test., %d)", e.signer, e.keyTag, other.KeyTag())
	}
}

// TestDNSSECFailureIdentity_FromRRSIG pins the identity extraction at the
// validation-failure site: the answer RRSIG names the signer zone and the
// failing key tag; with no RRSIG for the question, the identity degrades to
// the zone the walk expected to sign it.
func TestDNSSECFailureIdentity_FromRRSIG(t *testing.T) {
	zsk, zskPriv := genTestKey("signed.example.test.", dns.FlagZONE)
	a := aRec("www.signed.example.test.", "192.0.2.10")
	sig := signRRset([]dns.RR{a}, "signed.example.test.", zskPriv, zsk.KeyTag())
	resp := &dns.Msg{Answer: []dns.RR{a, sig}}
	q := Question{Name: "www.signed.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	signer, tag := dnssecFailureIdentity(resp, q, "example.test.")
	if signer != "signed.example.test." {
		t.Fatalf("signer = %s, want the RRSIG signer zone", signer)
	}
	if tag != zsk.KeyTag() {
		t.Fatalf("key tag = %d, want the RRSIG key tag %d", tag, zsk.KeyTag())
	}

	// No RRSIG for the question (missing signatures): zone-level identity.
	empty := &dns.Msg{Answer: []dns.RR{a}}
	signer, tag = dnssecFailureIdentity(empty, q, "example.test.")
	if signer != "example.test." || tag != 0 {
		t.Fatalf("identity = (%s, %d), want the walked zone with no key tag", signer, tag)
	}
}

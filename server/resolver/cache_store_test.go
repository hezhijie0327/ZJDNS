package resolver

import (
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ecsOptAt builds an RFC 7871 §7.1.1-shaped ECS option for one IPv4 address.
func ecsOptAt(ip string, prefix uint8) *edns.ECSOption {
	return &edns.ECSOption{
		Address:      netip.MustParseAddr(ip).AsSlice(),
		Family:       1,
		SourcePrefix: prefix,
	}
}

// newCacheStoreTestResolver wires a Resolver with a real in-memory store and
// no query client — the cache-funnel tests drive fill/warm paths directly.
func newCacheStoreTestResolver(t *testing.T) (*Resolver, cache.Store) {
	t.Helper()
	r := newTestResolver(nil)
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	r.cache = store
	return r, store
}

func aAnswerForA(name, ip string) []dns.RR {
	return []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}}
}

// TestStoreIfCacheable_RefusesTruncatedAndECSMismatch is the A10-1 red test:
// the single cache funnel must refuse a TC=1 result (partial RRsets
// self-poison the entry TTL) and a result whose ECS echo does not match the
// outbound option (RFC 7871 §7.3 MUST), and record the §7.3.1 scope on a
// stored entry.
func TestStoreIfCacheable_RefusesTruncatedAndECSMismatch(t *testing.T) {
	_, store := newCacheStoreTestResolver(t)
	outbound := ecsOptAt("198.51.100.7", 24)
	q := Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	// TC=1: refused.
	tcQR := &QueryResult{Cacheable: true, Truncated: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1")}
	if StoreIfCacheable(store, q.Name, q.Qtype, q.Qclass, outbound, tcQR) {
		t.Fatal("TC=1 result was written to the cache")
	}
	if _, found, _ := store.Get(q.Name, q.Qtype, q.Qclass, outbound); found {
		t.Fatal("TC=1 result cached")
	}

	// Mismatched echo: same FAMILY/prefix, different address bits — the
	// response MUST be dropped (RFC 7871 §7.3).
	misQR := &QueryResult{
		Cacheable: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1"),
		ECS: ecsOptAt("203.0.113.9", 24),
	}
	if StoreIfCacheable(store, q.Name, q.Qtype, q.Qclass, outbound, misQR) {
		t.Fatal("ECS echo mismatch result was written to the cache")
	}
	if _, found, _ := store.Get(q.Name, q.Qtype, q.Qclass, outbound); found {
		t.Fatal("ECS echo mismatch result cached")
	}

	// Matching echo: stored, and the §7.3.1 authoritative scope rides into
	// the entry so a /0-scope answer cannot serve every subnet.
	okQR := &QueryResult{
		Cacheable: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1"),
		ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 16, Address: outbound.Address},
	}
	if !StoreIfCacheable(store, q.Name, q.Qtype, q.Qclass, outbound, okQR) {
		t.Fatal("matching result refused")
	}
	entry, found, _ := store.Get(q.Name, q.Qtype, q.Qclass, outbound)
	if !found {
		t.Fatal("matching result not cached")
	}
	if entry.Scope != 16 {
		t.Fatalf("entry scope = %d, want the response echo's scope 16", entry.Scope)
	}
	entry.ReleaseOffsets()
}

// TestFillCacheFromResult_RefusesTruncatedAndECSMismatch drives the same
// gates through the fallback background fill (the A10-1 writer that bypassed
// the funnel).
func TestFillCacheFromResult_RefusesTruncatedAndECSMismatch(t *testing.T) {
	r, store := newCacheStoreTestResolver(t)
	outbound := ecsOptAt("198.51.100.7", 24)
	coord := &fallbackCoord{
		question:      Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		ecs:           outbound,
		cancelPrimary: func(error) {},
	}

	// TC=1 late primary: not cached.
	tcRes := &QueryResult{Cacheable: true, Truncated: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1"), Server: "10.0.0.1:53"}
	r.fillCacheFromResult(coord, tcRes)
	if _, found, _ := store.Get(coord.question.Name, coord.question.Qtype, coord.question.Qclass, outbound); found {
		t.Fatal("TC=1 fallback backfill cached")
	}

	// Mismatched ECS echo: not cached.
	misRes := &QueryResult{
		Cacheable: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1"), Server: "10.0.0.1:53",
		ECS: ecsOptAt("203.0.113.9", 24),
	}
	r.fillCacheFromResult(coord, misRes)
	if _, found, _ := store.Get(coord.question.Name, coord.question.Qtype, coord.question.Qclass, outbound); found {
		t.Fatal("ECS echo mismatch fallback backfill cached")
	}

	// Matching echo: cached with the echo's scope.
	okRes := &QueryResult{
		Cacheable: true, Rcode: dns.RcodeSuccess, Answer: aAnswerForA("example.com.", "192.0.2.1"), Server: "10.0.0.1:53",
		ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 16, Address: outbound.Address},
	}
	r.fillCacheFromResult(coord, okRes)
	entry, found, _ := store.Get(coord.question.Name, coord.question.Qtype, coord.question.Qclass, outbound)
	if !found {
		t.Fatal("matching fallback backfill not cached")
	}
	if entry.Scope != 16 {
		t.Fatalf("backfill entry scope = %d, want 16", entry.Scope)
	}
	entry.ReleaseOffsets()
}

// TestWarmFromMQResponse_ECSMismatchNotWarmed is the A10-2 red test: warmed
// QTx entries go through the same funnel as the miss path — an upstream
// echo that fails the RFC 7871 §7.3 MUST warms nothing, and a matching echo
// records the §7.3.1 scope on the warmed entry (previously every warmed
// entry stored scope 0 = serve-all-subnets).
func TestWarmFromMQResponse_ECSMismatchNotWarmed(t *testing.T) {
	r, store := newCacheStoreTestResolver(t)
	outbound := ecsOptAt("198.51.100.7", 24)
	resp := mqTestMsg()
	resp.Answer = append(resp.Answer,
		&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("2001:db8::1")},
		&dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeAAAA, OrigTTL: 300},
	)
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}

	// Mismatched echo: nothing warmed.
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, outbound, ecsOptAt("203.0.113.9", 24), true, 0, false)
	if _, found, _ := store.Get("example.com.", dns.TypeAAAA, dns.ClassINET, outbound); found {
		t.Fatal("MQTYPE-warmed entry written despite the ECS echo mismatch (RFC 7871 §7.3)")
	}

	// Matching echo: warmed, with the response echo's scope.
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, outbound,
		&edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 16, Address: outbound.Address}, true, 0, false)
	entry, found, _ := store.Get("example.com.", dns.TypeAAAA, dns.ClassINET, outbound)
	if !found {
		t.Fatal("MQTYPE-warmed entry missing for a matching echo")
	}
	if entry.Scope != 16 {
		t.Fatalf("warmed entry scope = %d, want the response echo's scope 16", entry.Scope)
	}
	entry.ReleaseOffsets()
}

// TestStoreIfCacheable_RefusesPoisoned pins the poison gate on the single
// cache funnel: a walk that observed a VerdictPoisoned response must never
// populate the cache — even though the TCP restart after it produced a
// clean answer, the observation means the name is contested and the
// forged RRsets of a later attempt must not be pinned for their TTL.
func TestStoreIfCacheable_RefusesPoisoned(t *testing.T) {
	_, store := newCacheStoreTestResolver(t)
	q := Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	poisoned := &QueryResult{
		Cacheable: true, Poisoned: true, Rcode: dns.RcodeSuccess,
		Answer: aAnswerForA("example.com.", "192.0.2.1"),
	}
	if StoreIfCacheable(store, q.Name, q.Qtype, q.Qclass, nil, poisoned) {
		t.Fatal("poisoned result was written to the cache")
	}
	if _, found, _ := store.Get(q.Name, q.Qtype, q.Qclass, nil); found {
		t.Fatal("poisoned result cached")
	}
	// A clean twin (same shape, no poison flag) still stores — the gate
	// keys on the poison observation, not the answer shape.
	clean := &QueryResult{
		Cacheable: true, Rcode: dns.RcodeSuccess,
		Answer: aAnswerForA("example.com.", "192.0.2.1"),
	}
	if !StoreIfCacheable(store, q.Name, q.Qtype, q.Qclass, nil, clean) {
		t.Fatal("clean twin refused")
	}
}

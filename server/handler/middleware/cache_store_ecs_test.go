// RFC 7871 §7.3.2 miss-path echo + §7.3.1 cache-time scope recording
// through buildFreshResponse and the metaStore SetWithMeta funnel.
package middleware

import (
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// plainSetStore hides Cache's SetWithMeta so StoreIfCacheable takes the
// plain Set branch (type assertion fails).
type plainSetStore struct {
	cache.Store
}

func (s plainSetStore) SetWithMeta(qname string, qtype, qclass uint16, ecs *config.ECSOption,
	answer, authority, additional []dns.RR, validated bool, rcode uint16, _ cache.EntryMeta,
) {
	s.Set(qname, qtype, qclass, ecs, answer, authority, additional, validated, rcode)
}

// TestCacheStore_MissEchoAuthoritativeScope pins the fresh-answer echo:
// the response echoes the authoritative's SCOPE (qr.ECS, the verified
// upstream echo), and the entry records it at cache time.
func TestCacheStore_MissEchoAuthoritativeScope(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	client := ecsOption(24, 0)
	qctx := (&handler.QueryContext{
		Req:           testQuery(t),
		Qname:         "example.com.",
		Qtype:         dns.TypeA,
		StartTime:     time.Now().Unix(),
		Protocol:      "udp",
		ECSOpt:        client,
		ECSFromClient: true,
		ECSOutbound:   edns.OutboundECS(client),
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			// The upstream echo: our clamped query + the authoritative's scope.
			ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 24, Address: client.Address},
		},
	}).InitQuestion()

	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil)

	if qctx.ECSOpt == nil || qctx.ECSOpt.ScopePrefix != 24 {
		t.Fatalf("miss-path echo scope = %v, want the authoritative's 24", qctx.ECSOpt)
	}
	entry, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, client)
	if !found {
		t.Fatal("result not cached")
	}
	if entry.Scope != 24 {
		t.Fatalf("cached scope = %d, want 24 recorded at cache time", entry.Scope)
	}
}

// TestCacheStore_MissEchoSilentScope0: an authoritative that sent no ECS
// option (qr.ECS nil) leaves the echo at scope 0 (RFC 7871 §7.3.1 — the
// correct use of 0) and records no scope with the entry.
func TestCacheStore_MissEchoSilentScope0(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	client := ecsOption(24, 5) // client hint — must not become the echo
	qctx := (&handler.QueryContext{
		Req:           testQuery(t),
		Qname:         "quiet.example.com.",
		Qtype:         dns.TypeA,
		StartTime:     time.Now().Unix(),
		Protocol:      "udp",
		ECSOpt:        client,
		ECSFromClient: true,
		ECSOutbound:   edns.OutboundECS(client),
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.2")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			ECS:       nil, // authoritative silent
		},
	}).InitQuestion()

	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil)

	if qctx.ECSOpt == nil || qctx.ECSOpt.ScopePrefix != 0 {
		t.Fatalf("silent-authoritative echo scope = %v, want 0", qctx.ECSOpt)
	}
	entry, found, _ := store.Get("quiet.example.com.", dns.TypeA, dns.ClassINET, client)
	if !found {
		t.Fatal("result not cached")
	}
	if entry.Scope != 0 {
		t.Fatalf("cached scope = %d, want 0", entry.Scope)
	}
}

// TestCacheStore_MissEchoNoClientECS: without a client ECS option the
// response gains no ECS at all (RFC 7871 §7.3) — the default-ECS injection
// rides ECSOutbound only — and qctx.ECSOpt stays untouched for the outbound
// path.
func TestCacheStore_MissEchoNoClientECS(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	defaultECS := ecsOption(24, 0)
	qctx := (&handler.QueryContext{
		Req:           testQuery(t),
		Qname:         "bare.example.com.",
		Qtype:         dns.TypeA,
		StartTime:     time.Now().Unix(),
		Protocol:      "udp",
		ECSOpt:        defaultECS,
		ECSFromClient: false, // client sent none — default injected
		ECSOutbound:   edns.OutboundECS(defaultECS),
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.3")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			ECS:       nil,
		},
	}).InitQuestion()

	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil)

	if qctx.ECSOpt != defaultECS {
		t.Fatal("ECS-less query must keep the injected option untouched (no echo clone)")
	}
}

// TestStoreIfCacheable_FeedsMeta pins the funnel: qr.ECS.ScopePrefix and
// qr.CompactRestored reach the entry only through the metaStore extension.
func TestStoreIfCacheable_FeedsMeta(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qr := &resolver.QueryResult{
		Answer:          []dns.RR{testARecord("192.0.2.4")},
		Rcode:           dns.RcodeSuccess,
		Cacheable:       true,
		ECS:             &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 20, Address: ecsOption(24, 0).Address},
		CompactRestored: true,
	}
	if !handler.StoreIfCacheable(store, "meta.example.com.", dns.TypeA, dns.ClassINET, ecsOption(24, 0), qr) {
		t.Fatal("cacheable result refused")
	}
	entry, found, _ := store.Get("meta.example.com.", dns.TypeA, dns.ClassINET, ecsOption(24, 0))
	if !found {
		t.Fatal("entry missing")
	}
	if entry.Scope != 20 {
		t.Fatalf("entry scope = %d, want qr.ECS's 20", entry.Scope)
	}
	if !entry.CompactRestored {
		t.Fatal("qr.CompactRestored did not reach the entry")
	}
}

// TestStoreIfCacheable_PlainSetFallback keeps the non-meta path honest: a
// store without SetWithMeta still receives entries via the plain Set.
func TestStoreIfCacheable_PlainSetFallback(t *testing.T) {
	store := plainSetStore{testStore(t)}
	defer func() { _ = store.Close() }()

	qr := &resolver.QueryResult{
		Answer:    []dns.RR{testARecord("192.0.2.5")},
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
		ECS:       &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 20, Address: ecsOption(24, 0).Address},
	}
	if !handler.StoreIfCacheable(store, "fallback.example.com.", dns.TypeA, dns.ClassINET, nil, qr) {
		t.Fatal("cacheable result refused")
	}
	if _, found, _ := store.Get("fallback.example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("plain-Set fallback did not store the entry")
	}
}

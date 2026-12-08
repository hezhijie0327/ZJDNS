package handler

import (
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestStoreIfCacheableNoCacheEDE verifies the belt-and-suspenders gate: a
// result carrying a ZJDNS no-cache EDE (fallback provenance or defense
// uncertainty) is refused even if Cacheable was left set.
func TestStoreIfCacheableNoCacheEDE(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)

	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	_ = q
	rr := &dns.A{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("93.184.216.34"),
	}

	qr := &resolver.QueryResult{
		Cacheable:   true,
		Answer:      []dns.RR{rr},
		Rcode:       dns.RcodeSuccess,
		UpstreamEDE: &dns.EDE{InfoCode: edns.EDEZJDNSFallback},
	}
	if StoreIfCacheable(store, "example.com", dns.TypeA, dns.ClassINET, nil, qr) {
		t.Fatal("fallback result must not be cached")
	}

	// A truncated result carries partial RRsets — caching it would serve
	// the incomplete answer for the entry TTL.
	qr.UpstreamEDE = nil
	qr.Truncated = true
	if StoreIfCacheable(store, "example.com", dns.TypeA, dns.ClassINET, nil, qr) {
		t.Fatal("truncated result must not be cached")
	}
	qr.Truncated = false

	// Control: without the EDE the same result is cacheable.
	qr.UpstreamEDE = nil
	if !StoreIfCacheable(store, "example.com", dns.TypeA, dns.ClassINET, nil, qr) {
		t.Fatal("plain result must be cacheable")
	}
	if _, found, _ := store.Get("example.com", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("control result must have been stored")
	}
}

// TestStoreIfCacheable_ECSEchoGateOnAllPaths pins the R1 P1 fix: the RFC
// 7871 §7.2.1 echo verification lives inside StoreIfCacheable, so every
// cache write path — including the background writers that carry no
// QueryContext (prefetch, stale refresh, MQTYPE merge, TC drain) — refuses
// an echo that does not match the §7.1.1-clamped outbound ECS.
func TestStoreIfCacheable_ECSEchoGateOnAllPaths(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	rr := &dns.A{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("93.184.216.34"),
	}
	// Client ECS /32 — the outbound copy the echo must match is the clamped
	// /24 (RFC 7871 §7.1.1).
	clientECS := &edns.ECSOption{Family: 1, SourcePrefix: 32, Address: netip.MustParseAddr("192.0.2.1").AsSlice()}

	matchingEcho := &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: netip.MustParseAddr("192.0.2.0").AsSlice()}
	foreignEcho := &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: netip.MustParseAddr("198.51.100.0").AsSlice()}

	goodQR := func(echo *edns.ECSOption) *resolver.QueryResult {
		return &resolver.QueryResult{
			Cacheable: true,
			Answer:    []dns.RR{rr},
			Rcode:     dns.RcodeSuccess,
			ECS:       echo,
		}
	}

	if !StoreIfCacheable(store, "echo.example.com", dns.TypeA, dns.ClassINET, clientECS, goodQR(matchingEcho)) {
		t.Fatal("a §7.3.2-conforming scope echo must be cached")
	}
	if StoreIfCacheable(store, "poison.example.com", dns.TypeA, dns.ClassINET, clientECS, goodQR(foreignEcho)) {
		t.Fatal("a foreign-subnet echo must be refused on the background path (RFC 7871 §7.2.1 poison gate)")
	}
	if entry, found, _ := store.Get("echo.example.com", dns.TypeA, dns.ClassINET, clientECS); !found || entry == nil {
		t.Fatal("the matching entry must still be present after the refusal")
	}
}

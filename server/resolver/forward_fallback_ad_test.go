package resolver

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// TestFillCacheFromResult_PreservesADSuppression pins the fallback
// background fill's meta pass-through: the fill claims to mirror the
// CacheStore middleware's gates, and the RFC 5155 §9.2 AD-suppression mark
// is one of them — an unmarked entry would assert AD on every later hit.
func TestFillCacheFromResult_PreservesADSuppression(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })

	_, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	coord := &fallbackCoord{
		cancelPrimary: cancel,
		question:      Question{Name: "fill.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}

	r := &Resolver{cache: store}
	r.fillCacheFromResult(coord, &QueryResult{
		Answer:             []dns.RR{&dns.A{Hdr: dns.Header{Name: "fill.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}},
		Rcode:              dns.RcodeSuccess,
		Cacheable:          true,
		Validated:          true,
		DNSSECADSuppressed: true,
	})

	entry, found, expired := store.Get("fill.example.com.", dns.TypeA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("validated result must fill the cache: found=%t expired=%t", found, expired)
	}
	if err := entry.Unpack(); err != nil {
		t.Fatalf("unpack filled entry: %v", err)
	}
	if !entry.ADSuppressed {
		t.Error("background fill dropped the ADSuppressed mark — later cache hits would assert AD")
	}
}

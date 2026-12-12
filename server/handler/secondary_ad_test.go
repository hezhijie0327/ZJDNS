package handler

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// TestSecondary_LookupKeepsADSuppression pins the cache-hit reconstruction:
// a flagged entry's RFC 5155 §9.2 AD-ineligible mark rides into the
// QueryResult — the DNS64 and CNAME consumers fold the flag from here, and
// dropping it would let a synthesized or aggregated result assert AD over
// suppressed input.
func TestSecondary_LookupKeepsADSuppression(t *testing.T) {
	mc := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = mc.Close() })
	name := "sec.example.com."
	mc.SetWithMeta(name, dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}},
		nil, nil, true, 0, cache.EntryMeta{ADSuppressed: true})

	// Nil resolver: the cache-hit path never reaches it.
	s := NewSecondary(mc, nil, nil)
	qr := s.Lookup(context.Background(), name, dns.TypeA, dns.ClassINET, nil, false)
	if qr == nil {
		t.Fatal("fresh cache entry expected")
	}
	if !qr.DNSSECADSuppressed {
		t.Error("cache-hit reconstruction dropped the ADSuppressed mark")
	}
	if !qr.Validated {
		t.Error("the entry's validated verdict must ride along unchanged")
	}
}

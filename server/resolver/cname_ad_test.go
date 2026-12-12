package resolver

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// TestCNAMEChain_AggregatesADSuppression pins the RFC 5155 §9.2 vertical
// through the chain aggregation: a single opt-out-suppressed hop makes the
// whole chain AD-ineligible.  Both hops are validated — hop one from a
// suppressed cache entry, hop two from a clean one — so the aggregate
// Validated=true must still carry the suppression mark; without it the
// chain result asserts AD over a suppressed hop.
func TestCNAMEChain_AggregatesADSuppression(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	alias := "alias.example.com."
	target := "target.example.com."

	store.SetWithMeta(alias, dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{&dns.CNAME{Hdr: dns.Header{Name: alias, Class: dns.ClassINET, TTL: 300}, Target: target}},
		nil, nil, true, 0, cache.EntryMeta{ADSuppressed: true})
	store.SetWithMeta(target, dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{&dns.A{Hdr: dns.Header{Name: target, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}},
		nil, nil, true, 0, cache.EntryMeta{})

	c := &CNAME{resolver: &Resolver{cache: store}}
	qr := c.resolveInner(context.Background(), Question{Name: alias, Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)

	if qr.Err != nil {
		t.Fatalf("chain walk failed: %v", qr.Err)
	}
	if !qr.Validated {
		t.Fatalf("both hops validated — the chain must aggregate to Validated=true")
	}
	if !qr.DNSSECADSuppressed {
		t.Error("chain lost the suppressed hop's mark — the aggregated result would assert AD over a suppressed hop")
	}
}

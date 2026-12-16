package resolver

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/lrumap"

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

	c := &Chaser{resolver: &Resolver{cache: store}}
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

// TestResolveInner_YXDOMAINCarriesADSuppression pins the YXDOMAIN exit of
// the chain aggregation: the hop that triggers the RFC 6672 §2.4 overflow
// contributes its suppression mark before the early return — the same
// accumulator the final return carries, so deleting the field on either
// exit alone fails this test.
func TestResolveInner_YXDOMAINCarriesADSuppression(t *testing.T) {
	longTarget := strings.Repeat("t", 63) + "." + strings.Repeat("u", 62) + "." + strings.Repeat("v", 62) + "." + strings.Repeat("w", 62) + "."
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })

	r := &Resolver{
		cache:     store,
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64), dnames: newDNAMECache()},
	}
	r.recursive.resolver = r

	// Hop one: a validated, AD-suppressed cache hit with an empty answer —
	// no CNAME, no target type, no yxdomain → the cached-DNAME branch runs.
	store.SetWithMeta("a.b.example.test.", dns.TypeA, dns.ClassINET, nil,
		nil,
		[]dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 900}, Minttl: 60}},
		nil, true, 0, cache.EntryMeta{ADSuppressed: true})

	answer, _ := harvestAnswer(t, "b.example.test.", longTarget, "test.", 300)
	r.recursive.harvestDNAMEs(answer, "test.", true)

	c := &Chaser{resolver: r}
	qr := c.resolveInner(context.Background(), Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)

	if qr.Err != nil {
		t.Fatalf("YXDOMAIN is a chain result, not an error: %v", qr.Err)
	}
	if qr.Rcode != dns.RcodeYXDomain || !qr.Validated {
		t.Fatalf("harness sanity: rcode=%s validated=%t, want YXDOMAIN validated", dns.RcodeToString[qr.Rcode], qr.Validated)
	}
	if !qr.DNSSECADSuppressed {
		t.Error("the YXDOMAIN exit dropped the suppressed hop's mark")
	}
}

// TestHarvestDNAMEs_RequiresPairedRRSIGs pins the RFC 4035 §5.3.3
// discipline on the DNAME cache: a DNAME whose signatures ride only in the
// Extra section passes validation and the strip (both collect sigs from
// Answer+Extra) but the strip emits no sigs — harvesting it would cache an
// entry at record TTL with a proof lacking its RRSIG, unbounded by the
// signature validity window.
func TestHarvestDNAMEs_RequiresPairedRRSIGs(t *testing.T) {
	rr := &Recursive{dnames: newDNAMECache()}
	d := &dns.DNAME{Hdr: dns.Header{Name: "cut.example.", Class: dns.ClassINET, TTL: 300}, Target: "alt.cut.example."}

	rr.harvestDNAMEs([]dns.RR{d}, "example.", true) // no RRSIG alongside

	if synth, _, _ := rr.cachedDNAMECNAME(Question{Name: "a.cut.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); synth != nil {
		t.Error("DNAME without paired RRSIGs entered the dnames cache — the entry outlives its signature discipline (RFC 4035 §5.3.3)")
	}
}

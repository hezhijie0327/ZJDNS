package resolver

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestResolveZoneCut_KeysCappedByDSTTL pins the parent-DS TTL cap at the
// zone-cut crossing: the two sibling DS-proven cache writers cap the stored
// key set at MinDSTTL (after a DS removal the old keys must stop validating
// within the DS lifetime) — the zone-cut path stored the keys for the full
// RRSIG validity instead, so a rolled-over zone kept validating on stale
// keys long after its DS retired.
func TestResolveZoneCut_KeysCappedByDSTTL(t *testing.T) {
	parent := newForwardZone(t, "parent.")
	child := newForwardZone(t, "child.parent.")
	root := newForwardZone(t, ".")

	childDS := parent.dsRRs(t, child) // DS TTL 3600 in the fixture — tighten below
	// Shorten the DS TTL to make the cap observable (the fixture's RRset TTL
	// is 3600; the cap must clamp the stored entry to the DS TTL, not the
	// signature lifetime).
	for _, rr := range childDS {
		if ds, ok := rr.(*dns.DS); ok {
			ds.Hdr.TTL = 60
		}
	}

	nsName := "ns1.child.parent."
	h := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) == 0 {
			return &transport.Result{Error: errors.New("unscripted")}
		}
		q := msg.Question[0]
		name := dnsutil.Canonical(q.Header().Name)
		qtype := dns.RRToType(q)
		resp := &dns.Msg{Rcode: dns.RcodeSuccess}
		dnsutil.SetQuestion(resp, name, qtype)
		switch {
		case name == "child.parent." && qtype == dns.TypeDNSKEY:
			resp.Answer = cloneRRs(child.dnskeyRRs(t))
		case name == "child.parent." && qtype == dns.TypeDS:
			resp.Answer = cloneRRs(childDS)
		case name == "child.parent." && qtype == dns.TypeNS:
			resp.Authoritative = true
			resp.Answer = []dns.RR{&dns.NS{Hdr: dns.Header{Name: "child.parent.", Class: dns.ClassINET, TTL: 3600}, Ns: nsName}}
			resp.Extra = []dns.RR{&dns.A{Hdr: dns.Header{Name: nsName, Class: dns.ClassINET, TTL: 3600}, Addr: netip.MustParseAddr("10.0.0.2")}}
		case name == "parent." && qtype == dns.TypeDNSKEY:
			resp.Answer = cloneRRs(parent.dnskeyRRs(t))
		case name == "parent." && qtype == dns.TypeDS:
			resp.Answer = cloneRRs(root.dsRRs(t, parent))
		case name == nsName && qtype == dns.TypeA:
			resp.Authoritative = true
			resp.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: nsName, Class: dns.ClassINET, TTL: 3600}, Addr: netip.MustParseAddr("10.0.0.2")}}
		case name == nsName && qtype == dns.TypeAAAA:
			resp.Authoritative = true // NODATA — IPv4-only fixture
		default:
			return &transport.Result{Error: errors.New("unscripted " + name)}
		}
		return &transport.Result{Response: resp}
	}
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{"10.0.0.1:53": h, "10.0.0.2:53": h}}

	rr := newTestRecursive()
	rr.resolver.queryClient = client
	rr.resolver.buildMsg = func(question Question, _ *edns.ECSOption, _, _ bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(question.Name), question.Qtype)
	}
	rr.rootCache = []string{"10.0.0.1:53"}
	rr.rootCacheTime = log.NowUnix()
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	cv := dnssec.NewCryptoValidator(store)
	cv.SetRootKeys([]*dns.DNSKEY{root.ksk})
	rr.resolver.validator = &Validator{Crypto: cv, Poisonguard: &defense.Detector{}}
	rr.resolver.cache = store
	rr.cache = store

	// The cut path needs the parent's verified keys in the chain (the walk
	// carries them from the level above) and the child's signed DNSKEYs in
	// the response (zoneCutSigner reads the RRSIG signer).
	chain := &dnssecChain{zoneDNSKEYs: []*dns.DNSKEY{parent.ksk, parent.zsk}}
	resp := &dns.Msg{Rcode: dns.RcodeSuccess}
	resp.Answer = cloneRRs(child.dnskeyRRs(t))
	ok, err := rr.resolveZoneCut(context.Background(), resp, []string{"10.0.0.1:53"}, Question{Name: "www.child.parent.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, "parent.", nil, false, chain, 0)
	if !ok {
		t.Fatalf("resolveZoneCut failed: err=%v ede=%d", err, chain.lastEDECode)
	}
	keys := cv.ZoneKeys("child.parent.")
	if len(keys) == 0 {
		t.Fatal("child keys not cached after a proven cut")
	}
	// The verified-key memo lives under the internal TYPE65534 namespace —
	// never the client-visible (zone, DNSKEY) key (§5: internal memo under a
	// client-visible cache key).
	entry, _, _ := store.Get("child.parent.", 65534, dns.ClassINET, nil)
	if entry == nil {
		t.Fatal("TYPE65534 entry missing")
	}
	if entry.TTL > 60 {
		t.Fatalf("child key entry TTL = %d, want capped at the DS TTL (60)", entry.TTL)
	}
}

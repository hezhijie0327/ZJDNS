package middleware

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/dns64"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// mockEDEResolver returns a canned QueryResult for every query — the DNS64
// mark-propagation test uses it as the Secondary's A-lookup source.
type mockEDEResolver struct {
	result *resolver.QueryResult
}

func (m *mockEDEResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	return m.result
}

func (m *mockEDEResolver) UpstreamServers() []*config.UpstreamServer { return nil }

// TestDNS64_MarkedAPropagatesNoCacheEDE pins the defense-mark aggregation at
// the DNS64 synthesis point: an A answer served under the defense-uncertain
// mark (EDE 65281, never cached) must mark the synthesized AAAA too — a
// poisoned A record must not gain a full-TTL cache life through synthesis.
// Mirrors the resolver CNAME aggregation's AND semantics (cname.go).
func TestDNS64_MarkedAPropagatesNoCacheEDE(t *testing.T) {
	synth, err := dns64.New(config.DefaultDNS64Prefix)
	if err != nil {
		t.Fatalf("synthesizer: %v", err)
	}
	marked := &resolver.QueryResult{
		Answer: []dns.RR{&dns.A{
			Hdr:  dns.Header{Name: "marked.example.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("9.9.9.9"),
		}},
		Rcode:       dns.RcodeSuccess,
		Validated:   true,
		Cacheable:   true,
		UpstreamEDE: &dns.EDE{InfoCode: edns.EDEZJDNSDefenseUncertain},
	}
	d := &DNS64{
		synthesizer: synth,
		secondary:   handler.NewSecondary(nil, &mockEDEResolver{result: marked}, nil),
	}

	qctx := &handler.QueryContext{
		Qname:  "marked.example.",
		Qtype:  dns.TypeAAAA,
		Qclass: dns.ClassINET,
		Req:    dnsutil.SetQuestion(new(dns.Msg), "marked.example.", dns.TypeAAAA),
		ResolutionResult: &resolver.QueryResult{
			Rcode:     dns.RcodeSuccess, // empty NOERROR AAAA — synthesis proceeds
			Validated: true,
			Cacheable: true,
		},
		Resolved: true,
	}
	if err := d.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		return nil
	})).ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("serve: %v", err)
	}

	qr := qctx.ResolutionResult
	if len(qr.Answer) == 0 {
		t.Fatal("synthesis did not run — no AAAA records")
	}
	if qr.UpstreamEDE == nil || qr.UpstreamEDE.InfoCode != edns.EDEZJDNSDefenseUncertain {
		t.Fatalf("defense-uncertain mark dropped at the DNS64 aggregation point: UpstreamEDE=%v — StoreIfCacheable would cache a poisoned synthesis", qr.UpstreamEDE)
	}
}

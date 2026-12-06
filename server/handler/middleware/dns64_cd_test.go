package middleware

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdns64 "zjdns/internal/dns64"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// aOnlyResolver answers every query with one A record — the DNS64 secondary
// A-lookup source.  The call counter proves which paths reached it.
type aOnlyResolver struct {
	called int
}

func (r *aOnlyResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	r.called++
	// A globally routable address — the RFC 6052 §3.1 WKP rule skips
	// non-global IPv4 (documentation/bogon ranges) during synthesis.
	return &resolver.QueryResult{
		Answer:    []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("93.184.216.34")}},
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
	}
}

func (r *aOnlyResolver) UpstreamServers() []*config.UpstreamServer { return nil }

// TestDNS64_CDGatesSynthesis pins RFC 6147 §5.5 step 3 (F2): a query with
// the CD (and DO) bit set MUST NOT receive synthesized AAAA records — the
// client validates and synthesizes on its own, and synthesized data would
// fail its validation (§5.3 case 7).  The gate applies to synthesis only:
// real AAAA answers and the CD-clear control path are untouched.
func TestDNS64_CDGatesSynthesis(t *testing.T) {
	synth, err := zdns64.New("64:ff9b::/96")
	if err != nil {
		t.Fatal(err)
	}
	res := &aOnlyResolver{}
	m := &DNS64{
		synthesizer: synth,
		secondary:   handler.NewSecondary(nil, res, nil),
	}
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })

	buildQctx := func(cd, do bool) *handler.QueryContext {
		req := new(dns.Msg)
		req.Question = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
		req.CheckingDisabled = cd
		req.Security = do
		return (&handler.QueryContext{
			Req:    req,
			Qname:  "example.com.",
			Qtype:  dns.TypeAAAA,
			Qclass: dns.ClassINET,
			// The EDNS middleware populates this in production — DNS64 reads
			// the parsed DO bit, not the raw request.
			ClientRequestedDNSSEC: do,
			// The AAAA resolution completed with an empty answer — the
			// synthesis-eligible shape.
			Resolved:         true,
			ResolutionResult: &resolver.QueryResult{Rcode: dns.RcodeSuccess, Cacheable: true},
		}).InitQuestion()
	}

	t.Run("CD+DO skips synthesis", func(t *testing.T) {
		qctx := buildQctx(true, true)
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if res.called != 0 {
			t.Error("CD+DO query must not trigger the secondary A lookup (RFC 6147 §5.5)")
		}
		if len(qctx.ResolutionResult.Answer) != 0 {
			t.Errorf("CD+DO query got %d synthesized AAAA records — RFC 6147 §5.5 violation", len(qctx.ResolutionResult.Answer))
		}
	})

	t.Run("CD clear synthesizes", func(t *testing.T) {
		qctx := buildQctx(false, true)
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if res.called == 0 {
			t.Fatal("the CD-clear control path must perform the secondary A lookup")
		}
		if len(qctx.ResolutionResult.Answer) == 0 {
			t.Fatal("expected synthesized AAAA records on the CD-clear path")
		}
	})

	t.Run("real AAAA passes through with CD", func(t *testing.T) {
		res.called = 0
		qctx := buildQctx(true, true)
		qctx.ResolutionResult.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60},
			Addr: netip.MustParseAddr("2001:db8::1"),
		}}
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if res.called != 0 {
			t.Error("a real AAAA answer must pass through without a secondary lookup")
		}
		if len(qctx.ResolutionResult.Answer) != 1 {
			t.Errorf("real AAAA answer modified: %d records", len(qctx.ResolutionResult.Answer))
		}
	})
}

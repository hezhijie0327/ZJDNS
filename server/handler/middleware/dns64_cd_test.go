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
// A-lookup source.  The call counter proves which paths reached it; the
// optional flags shape the A answer's DNSSEC verdict.
type aOnlyResolver struct {
	called       int
	ede          *dns.EDE // optional ZJDNS no-cache mark carried on the A answer
	validated    bool
	adSuppressed bool
}

func (r *aOnlyResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	r.called++
	// A globally routable address — the RFC 6052 §3.1 WKP rule skips
	// non-global IPv4 (documentation/bogon ranges) during synthesis.
	return &resolver.QueryResult{
		Answer:             []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("93.184.216.34")}},
		Rcode:              dns.RcodeSuccess,
		Cacheable:          true,
		Validated:          r.validated,
		DNSSECADSuppressed: r.adSuppressed,
		UpstreamEDE:        r.ede,
	}
}

func (r *aOnlyResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (r *aOnlyResolver) IsTrustedRootKeyTag(uint16) bool { return false }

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
		return initQuestion(&handler.QueryContext{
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
		})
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

// TestDNS64_FallbackMarkPropagatesFromA pins the no-cache mark propagation
// across synthesis: the secondary A lookup's ZJDNS fallback mark (EDE 65280)
// must ride onto the synthesized result — a AAAA-side-only check would give
// a fallback-provenance A record a full-TTL cache life through DNS64
// synthesis.  The AAAA side's own mark is equally kept (the AND-shape the
// CNAME aggregation uses).
func TestDNS64_FallbackMarkPropagatesFromA(t *testing.T) {
	synth, err := zdns64.New("64:ff9b::/96")
	if err != nil {
		t.Fatal(err)
	}
	marked := &dns.EDE{InfoCode: edns.EDEZJDNSFallback}
	res := &aOnlyResolver{ede: marked}
	m := &DNS64{
		synthesizer: synth,
		secondary:   handler.NewSecondary(nil, res, nil),
	}
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })

	buildQctx := func() *handler.QueryContext {
		req := new(dns.Msg)
		req.Question = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
		return initQuestion(&handler.QueryContext{
			Req:                   req,
			Qname:                 "example.com.",
			Qtype:                 dns.TypeAAAA,
			Qclass:                dns.ClassINET,
			ClientRequestedDNSSEC: true,
			Resolved:              true,
			ResolutionResult:      &resolver.QueryResult{Rcode: dns.RcodeSuccess, Cacheable: true},
		})
	}

	t.Run("A-side mark propagates", func(t *testing.T) {
		qctx := buildQctx()
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if len(qctx.ResolutionResult.Answer) == 0 {
			t.Fatal("expected synthesized AAAA records")
		}
		if !edns.IsZJDNSNoCacheEDE(qctx.ResolutionResult.UpstreamEDE) {
			t.Fatal("synthesized result lost the A lookup's fallback no-cache mark")
		}
	})

	t.Run("AAAA-side mark kept", func(t *testing.T) {
		qctx := buildQctx()
		qctx.ResolutionResult.UpstreamEDE = marked
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if !edns.IsZJDNSNoCacheEDE(qctx.ResolutionResult.UpstreamEDE) {
			t.Fatal("synthesized result lost the AAAA result's own fallback mark")
		}
	})

	// The genuinely-new branch: a NON-mark AAAA EDE (an unrelated upstream
	// diagnostic) is OVERWRITTEN by the A side's fallback mark — the no-cache
	// mark wins over an unrelated EDE (conservative AND-shape: either input
	// carrying it marks the result).
	t.Run("unrelated AAAA EDE overwritten by A mark", func(t *testing.T) {
		qctx := buildQctx()
		qctx.ResolutionResult.UpstreamEDE = &dns.EDE{InfoCode: 23} // Network Error — not the mark
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if !edns.IsZJDNSNoCacheEDE(qctx.ResolutionResult.UpstreamEDE) {
			t.Fatal("the A lookup's fallback mark lost to an unrelated AAAA EDE — the synthesized result stays cacheable at full TTL")
		}
	})
}

// TestDNS64_MixedAnswerDropsOffending pins RFC 6147 §5.1.4: a real answer
// mixing usable AAAAs with IPv4-mapped placeholders serves ONLY the usable
// records — the responder MUST NOT return the offending AAAAs — while a
// clean answer passes through unfiltered and CNAME chain links stay.
func TestDNS64_MixedAnswerDropsOffending(t *testing.T) {
	synth, err := zdns64.New("64:ff9b::/96")
	if err != nil {
		t.Fatal(err)
	}
	m := &DNS64{synthesizer: synth}
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })

	run := func(answer []dns.RR) *resolver.QueryResult {
		req := new(dns.Msg)
		req.Question = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
		qctx := initQuestion(&handler.QueryContext{
			Req:              req,
			Qname:            "example.com.",
			Qtype:            dns.TypeAAAA,
			Qclass:           dns.ClassINET,
			Resolved:         true,
			ResolutionResult: &resolver.QueryResult{Rcode: dns.RcodeSuccess, Cacheable: true, Answer: answer},
		})
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		return qctx.ResolutionResult
	}

	realAAAA := &dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("2001:db8::1")}
	mapped := &dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("::ffff:192.0.2.1")}
	cname := &dns.CNAME{Hdr: dns.Header{Name: "alias.example.com.", Class: dns.ClassINET, TTL: 60}, Target: "example.com."}

	got := run([]dns.RR{cname, realAAAA, mapped})
	if len(got.Answer) != 2 {
		t.Fatalf("mixed answer served %d records, want 2 (CNAME + usable AAAA): %v", len(got.Answer), got.Answer)
	}
	if got.Answer[0] != dns.RR(cname) || got.Answer[1] != dns.RR(realAAAA) {
		t.Fatal("mixed answer kept the wrong records — the offending AAAA must be dropped")
	}

	clean := run([]dns.RR{realAAAA})
	if len(clean.Answer) != 1 || clean.Answer[0] != dns.RR(realAAAA) {
		t.Fatal("clean answer must pass through unfiltered (same slice)")
	}
}

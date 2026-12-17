package middleware

import (
	"context"
	"net/netip"
	"testing"
	zdns64 "zjdns/internal/dns64"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// The cache key carries no CD dimension (cache/key.go), and CacheLookup
// sits BEFORE DNS64 in the chain — a fresh hit never reaches the §5.5
// synthesis gate.  Two results therefore must not enter the shared
// (qname, AAAA, class, ECS) key:
//
//   - the DNS64-synthesized answer: a CD+DO client served the stored
//     synthesis would receive records RFC 6147 §5.5 forbids for it
//     (synthesized data fails its own validation, §5.3 case 7);
//   - the CD+DO-skipped raw NODATA: it poisons the key, suppressing
//     synthesis for every non-CD client for the entry's full TTL.
//
// The funnel's qr.Cacheable flag is the one channel both fixes ride.
func TestDNS64_SynthesisResultNotCacheable(t *testing.T) {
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

	buildQctx := func(cd bool) *handler.QueryContext {
		req := new(dns.Msg)
		req.Question = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
		req.CheckingDisabled = cd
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

	t.Run("synthesized answer marked uncacheable", func(t *testing.T) {
		qctx := buildQctx(false)
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if len(qctx.ResolutionResult.Answer) == 0 {
			t.Fatal("expected synthesized AAAA records")
		}
		if qctx.ResolutionResult.Cacheable {
			t.Fatal("synthesized answer cached under the CD-less shared key — CD+DO hits would bypass the §5.5 gate")
		}
	})

	t.Run("CD+DO skipped NODATA marked uncacheable", func(t *testing.T) {
		qctx := buildQctx(true)
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if qctx.ResolutionResult.Cacheable {
			t.Fatal("raw NODATA cached under the shared key — synthesis suppressed for every non-CD client for the entry TTL")
		}
	})

	t.Run("real AAAA answer stays cacheable", func(t *testing.T) {
		qctx := buildQctx(true)
		qctx.ResolutionResult.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60},
			Addr: netip.MustParseAddr("2001:db8::1"),
		}}
		if err := m.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if !qctx.ResolutionResult.Cacheable {
			t.Fatal("a real AAAA answer lost its cacheability — only synthesis-affected results are uncacheable")
		}
	})
}

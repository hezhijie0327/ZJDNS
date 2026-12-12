package middleware

import (
	"testing"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// TestDNS64_ADSuppressionSticky pins the RFC 5155 §9.2 propagation through
// synthesis: an AD-ineligible A input makes the synthesized result
// AD-ineligible — sticky OR, mirroring the resolver's CNAME aggregation.
// Without it the synthesized answer asserts AD over opt-out-validated input.
func TestDNS64_ADSuppressionSticky(t *testing.T) {
	synth, err := zdns64Synth()
	if err != nil {
		t.Fatal(err)
	}

	build := func(aqrValidated, aqrSuppressed bool) *resolver.QueryResult {
		res := &aOnlyResolver{validated: aqrValidated, adSuppressed: aqrSuppressed}
		m := &DNS64{synthesizer: synth, secondary: handler.NewSecondary(nil, res, nil)}
		qr := &resolver.QueryResult{Rcode: dns.RcodeSuccess, Cacheable: true, Validated: true}
		qctx := initQuestion(&handler.QueryContext{
			Req:              newAAAAQuery(t),
			Qname:            "sticky.example.com.",
			Qtype:            dns.TypeAAAA,
			Qclass:           dns.ClassINET,
			Resolved:         true,
			ResolutionResult: qr,
		})
		runDNS64(t, m, qctx)
		return qr
	}

	t.Run("suppressed A input propagates", func(t *testing.T) {
		qr := build(true, true)
		if len(qr.Answer) == 0 {
			t.Fatal("no synthesized AAAA records")
		}
		if !qr.DNSSECADSuppressed {
			t.Error("synthesized result lost the suppressed A-side mark — it would assert AD over opt-out-validated input")
		}
	})

	t.Run("clean inputs stay AD-eligible", func(t *testing.T) {
		qr := build(true, false)
		if len(qr.Answer) == 0 {
			t.Fatal("no synthesized AAAA records")
		}
		if qr.DNSSECADSuppressed {
			t.Error("clean inputs must not gain the suppression mark")
		}
	})
}

// RFC 6147 §5.1.2/§5.1.3 error handling: non-NXDOMAIN rcodes and failed/
// timed-out upstream exchanges are treated as NOERROR with an empty answer
// section — synthesis proceeds.
package middleware

import (
	"context"
	"errors"
	"testing"
	zdns64 "zjdns/internal/dns64"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

func zdns64Synth() (*zdns64.Synthesizer, error) {
	return zdns64.New("64:ff9b::/96")
}

func newAAAAQuery(t *testing.T) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "err.example.com.", Class: dns.ClassINET}}}
	return req
}

// runDNS64 drives the DNS64 middleware over a pre-populated resolution
// result (the Resolution middleware's output shape).
func runDNS64(t *testing.T, synthD *DNS64, qctx *handler.QueryContext) {
	t.Helper()
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })
	if err := synthD.Wrap(next).ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
}

// TestDNS64_ErrorRcodesSynthesize pins §5.1.2: any rcode other than
// NXDOMAIN — and §5.1.3 timeouts (treated as SERVFAIL) — is processed as
// NOERROR with an empty answer: the secondary A lookup runs and the
// synthesized AAAA replaces the error.
func TestDNS64_ErrorRcodesSynthesize(t *testing.T) {
	synth, err := zdns64Synth()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		rcode    uint16
		queryErr error
	}{
		{"SERVFAIL", dns.RcodeServerFailure, nil},
		{"REFUSED", dns.RcodeRefused, nil},
		{"FORMERR", dns.RcodeFormatError, nil},
		{"timeout-as-SERVFAIL", dns.RcodeSuccess, errors.New("upstream exchange timed out")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := &aOnlyResolver{}
			m := &DNS64{synthesizer: synth, secondary: handler.NewSecondary(nil, res, nil)}
			qr := &resolver.QueryResult{Rcode: tc.rcode, Cacheable: false, Err: tc.queryErr}
			qctx := (&handler.QueryContext{
				Req:              newAAAAQuery(t),
				Qname:            "err.example.com.",
				Qtype:            dns.TypeAAAA,
				Qclass:           dns.ClassINET,
				Resolved:         true,
				ResolutionResult: qr,
			}).InitQuestion()
			runDNS64(t, m, qctx)

			if res.called != 1 {
				t.Fatalf("%s: secondary A lookup ran %d times, want 1 (RFC 6147 §5.1.2/§5.1.3)", tc.name, res.called)
			}
			if len(qr.Answer) == 0 {
				t.Fatalf("%s: no synthesized AAAA records", tc.name)
			}
			if qr.Rcode != dns.RcodeSuccess {
				t.Fatalf("%s: served rcode = %d, want NOERROR after synthesis", tc.name, qr.Rcode)
			}
			if qr.Err != nil {
				t.Fatalf("%s: error left set — the synthesized answer would be dropped by CacheStore", tc.name)
			}
		})
	}
}

// TestDNS64_NXDOMAINNotSynthesized: §5.1.2's NXDOMAIN branch is handled by
// normal DNS operation — no A lookup, error passed through as received.
func TestDNS64_NXDOMAINNotSynthesized(t *testing.T) {
	synth, err := zdns64Synth()
	if err != nil {
		t.Fatal(err)
	}
	res := &aOnlyResolver{}
	m := &DNS64{synthesizer: synth, secondary: handler.NewSecondary(nil, res, nil)}
	qr := &resolver.QueryResult{Rcode: dns.RcodeNameError, Cacheable: true}
	qctx := (&handler.QueryContext{
		Req:              newAAAAQuery(t),
		Qname:            "nx.example.com.",
		Qtype:            dns.TypeAAAA,
		Qclass:           dns.ClassINET,
		Resolved:         true,
		ResolutionResult: qr,
	}).InitQuestion()
	runDNS64(t, m, qctx)

	if res.called != 0 {
		t.Fatal("NXDOMAIN must not trigger the secondary A lookup")
	}
	if qr.Rcode != dns.RcodeNameError || len(qr.Answer) != 0 {
		t.Fatalf("NXDOMAIN result modified: rcode=%d answers=%d", qr.Rcode, len(qr.Answer))
	}
}

// TestDNS64_CDDOErrorNotSynthesized: the §5.5 CD+DO gate fires before the
// §5.1.2 clearing — a failed lookup for a validating client is served as
// received, never rewritten into an empty NOERROR.
func TestDNS64_CDDOErrorNotSynthesized(t *testing.T) {
	synth, err := zdns64Synth()
	if err != nil {
		t.Fatal(err)
	}
	res := &aOnlyResolver{}
	m := &DNS64{synthesizer: synth, secondary: handler.NewSecondary(nil, res, nil)}
	wantErr := errors.New("upstream exchange timed out")
	qr := &resolver.QueryResult{Rcode: dns.RcodeServerFailure, Err: wantErr}
	req := newAAAAQuery(t)
	req.CheckingDisabled = true
	req.Security = true
	qctx := (&handler.QueryContext{
		Req:                   req,
		Qname:                 "cd.example.com.",
		Qtype:                 dns.TypeAAAA,
		Qclass:                dns.ClassINET,
		Resolved:              true,
		ResolutionResult:      qr,
		ClientRequestedDNSSEC: true,
	}).InitQuestion()
	runDNS64(t, m, qctx)

	if res.called != 0 {
		t.Fatal("CD+DO client must not trigger the secondary A lookup")
	}
	if qr.Rcode != dns.RcodeServerFailure || qr.Err == nil {
		t.Fatalf("CD+DO error result rewritten: rcode=%d err=%v — must serve as received", qr.Rcode, qr.Err)
	}
}

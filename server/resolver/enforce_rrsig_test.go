package resolver

import (
	"context"
	"errors"
	"testing"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// enforceStubClient returns a client whose every query fails — the RRSIG
// retry it feeds re-asks the same nameservers, so the missing-signature
// verdict stands and the interceptor fires.
func enforceStubClient() *fakeNSClient {
	return &fakeNSClient{handlers: map[string]nsScriptHandler{
		"stub:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			return &transport.Result{Error: errors.New("stub: no retry answer")}
		},
	}}
}

// enforceRRSIGChain builds the signed-zone chain state: a verified delegation
// (childDS) plus the zone's verified DNSKEYs — the answer must carry a valid
// RRSIG chain over them.
func enforceRRSIGChain(zone string) *dnssecChain {
	return &dnssecChain{
		childDS: []*dns.DS{{
			Hdr:    dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
			KeyTag: 12345, Algorithm: dns.ECDSAP256SHA256, DigestType: dns.SHA256,
			Digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		}},
		zoneDNSKEYs: []*dns.DNSKEY{{
			Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
			Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
		}},
	}
}

// TestProcessAnswerWithDNSSEC_EnforceInterceptsMissingRRSIG pins the RFC 4035
// §5.2 fail-closed posture: a signed zone whose answer lost its signatures is
// bogus, not insecure — dnssec_enforce intercepts the signature-stripped
// answer instead of serving it (the pre-fix RRSIGsMissing exemption let an
// on-path interferer strip signatures with impunity).
func TestProcessAnswerWithDNSSEC_EnforceInterceptsMissingRRSIG(t *testing.T) {
	rr := newTestRecursive()
	rr.resolver.queryClient = enforceStubClient()
	rr.dnssecEnforce = true

	zone := "stripped.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}} // signatures stripped
	chain := enforceRRSIGChain(zone)

	q := Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"stub:53"}, q, dnsutil.Fqdn(zone), nil, false, false, chain, &validated, nil, 0)

	if term == nil || term.Err == nil {
		t.Fatalf("enforce must intercept the signature-stripped answer of a signed zone, got %+v", term)
	}
	if term.DNSSECEDE != dns.ExtendedErrorRRSIGsMissing {
		t.Errorf("EDE = %d (%s), want RRSIGsMissing", term.DNSSECEDE, dns.ExtendedErrorToString[term.DNSSECEDE])
	}
	if len(term.Answer) != 0 {
		t.Errorf("intercepted result must not carry the answer, got %d records", len(term.Answer))
	}
}

// TestProcessAnswerWithDNSSEC_MissingRRSIGWithoutEnforce pins the off-switch:
// without dnssec_enforce the stripped answer is served unvalidated — and the
// RRSIGsMissing EDE keeps it out of every cache (DNSSECCacheable is
// fail-closed for the bogus class, RFC 4035 §5.2).
func TestProcessAnswerWithDNSSEC_MissingRRSIGWithoutEnforce(t *testing.T) {
	rr := newTestRecursive()
	rr.resolver.queryClient = enforceStubClient()

	zone := "stripped.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	chain := enforceRRSIGChain(zone)

	q := Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"stub:53"}, q, dnsutil.Fqdn(zone), nil, false, false, chain, &validated, nil, 0)

	if term == nil || term.Err != nil {
		t.Fatalf("without enforce the answer is served, got err=%v", term)
	}
	if len(term.Answer) != 1 {
		t.Fatalf("served answer = %d records, want the stripped answer itself", len(term.Answer))
	}
	if term.Validated {
		t.Error("served answer must not claim validation")
	}
	if DNSSECCacheable(term.Validated, term.DNSSECEDE) {
		t.Error("RRSIGsMissing must not be cacheable (RFC 4035 §5.2 fail-closed)")
	}
}

// TestProcessAnswerWithDNSSEC_PropagatesADSuppression pins the RFC 5155
// §9.2 vertical's terminal contract: a chain whose level gate recorded AD
// suppression hands the mark to the Answer-bearing terminal.  A terminal
// without it lets a validated result assert AD over an opt-out-suppressed
// answer — the fresh gate and the cache meta both read the flag from here.
func TestProcessAnswerWithDNSSEC_PropagatesADSuppression(t *testing.T) {
	rr := newTestRecursive()
	rr.resolver.queryClient = enforceStubClient()

	zone := "suppressed.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	chain := enforceRRSIGChain(zone)
	chain.adSuppressed = true // the level gate's RFC 5155 §9.2 mark (sticky)

	q := Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"stub:53"}, q, dnsutil.Fqdn(zone), nil, false, false, chain, &validated, nil, 0)

	if term == nil || term.Err != nil {
		t.Fatalf("without enforce the answer is served, got err=%v", term)
	}
	if !term.DNSSECADSuppressed {
		t.Error("terminal dropped chain.adSuppressed — a validated result would assert AD over an opt-out-suppressed answer")
	}
}

// TestProcessAnswerWithDNSSEC_MissingRRSIGCDServed pins the RFC 4035 §5.5
// CD=1 switch: with CD the full response is served even under enforce — no
// AD assertion, bogus-class EDE keeps it out of every cache.
func TestProcessAnswerWithDNSSEC_MissingRRSIGCDServed(t *testing.T) {
	rr := newTestRecursive()
	rr.resolver.queryClient = enforceStubClient()
	rr.dnssecEnforce = true

	zone := "stripped.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	chain := enforceRRSIGChain(zone)

	q := Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA, Qclass: dns.ClassINET, CD: true}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"stub:53"}, q, dnsutil.Fqdn(zone), nil, false, false, chain, &validated, nil, 0)

	if term == nil || term.Err != nil {
		t.Fatalf("CD=1 must serve the full response under enforce, got err=%v", term)
	}
	if len(term.Answer) != 1 || term.Validated {
		t.Fatalf("CD-served answer = %d records validated=%t, want 1 record unvalidated", len(term.Answer), term.Validated)
	}
}

package resolver

import (
	"context"
	"testing"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestProcessAnswerWithDNSSEC_ZoneCutSuppressionStaysValidated pins the last
// un-fold of the AD vertical: a validated answer at a secure zone cut whose
// proof carries an AD-ineligible component (the RFC 4035 §3.2.3 cross-zone
// skip / RFC 5155 §9.2 opt-out shape) must stay VALIDATED — folding it into
// validated=false misclassified the answer as RRSIGsMissing (EDE 10), which
// breaks dnssec_enforce (false SERVFAIL for a cryptographically sound
// response) and loses cacheability.  The mark travels via chain.adSuppressed
// and the AD gates withhold the bit instead.
func TestProcessAnswerWithDNSSEC_ZoneCutSuppressionStaysValidated(t *testing.T) {
	// Hermetic NS-address resolution: the child NS name resolves through the
	// root-hints walk, so point the hints at the scripted parent server.
	rootHintsOnce.Do(func() {})
	oldHints := rootHints
	rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
	t.Cleanup(func() { rootHints = oldHints })

	rr := newTestRecursive()
	// Real outgoing questions — newTestRecursive's empty buildMsg would fail
	// the RFC 5452 §9.1 question-echo gate on every scripted response.
	rr.resolver.buildMsg = func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
	}

	parent, child, cdn := "example", "cut.example", "cdn.example.net"
	parentKey, parentPriv := genTestKey(parent, 257)
	childKey, childPriv := genTestKey(child, 256)
	cdnKey, cdnPriv := genTestKey(cdn, 256)
	childDS := childKey.ToDS(dns.SHA256)

	// Parent: DS RRset (parent-signed) + child NS referral with glue; also
	// answers the child NS address query so resolveNSAddressesConcurrent
	// needs no second hop.
	parentHandler := func(_ context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) == 0 {
			return nsReply(msg, dns.RcodeNameError)
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		switch dns.RRToType(msg.Question[0]) {
		case dns.TypeDS:
			dsRRset := []dns.RR{childDS}
			resp.Answer = append(resp.Answer, childDS, signRRset(dsRRset, parent, parentPriv, parentKey.KeyTag()))
			resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: dnsutil.Fqdn(child), Class: dns.ClassINET, TTL: 300}, Ns: "ns." + dnsutil.Fqdn(child)})
			resp.Extra = append(resp.Extra, aRec("ns."+child, "10.9.0.2"))
		default:
			resp.Answer = append(resp.Answer, aRec("ns."+child, "10.9.0.2"))
		}
		return &transport.Result{Response: resp}
	}
	childHandler := func(_ context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) > 0 && dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
			resp := zdnsutil.SetReply(new(dns.Msg), msg)
			resp.Authoritative = true
			keyRRset := []dns.RR{childKey}
			resp.Answer = append(resp.Answer, childKey, signRRset(keyRRset, child, childPriv, childKey.KeyTag()))
			return &transport.Result{Response: resp}
		}
		return nsReply(msg, dns.RcodeNameError)
	}
	rr.resolver.queryClient = &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.9.0.1:53": parentHandler,
		"10.9.0.2:53": childHandler,
	}}

	// The zone-cut answer: child-signed CNAME (validates with the child
	// keys) + third-zone-signed A (cross-zone skip → adSuppressed).
	cname := &dns.CNAME{Hdr: dns.Header{Name: "www.cut.example.", Class: dns.ClassINET, TTL: 300}, Target: "x.cdn.example.net."}
	cdnA := aRec("x.cdn.example.net.", "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{
		cname, signRRset([]dns.RR{cname}, child, childPriv, childKey.KeyTag()),
		cdnA, signRRset([]dns.RR{cdnA}, cdn, cdnPriv, cdnKey.KeyTag()),
	}}

	chain := &dnssecChain{zoneDNSKEYs: []*dns.DNSKEY{parentKey}}
	q := Question{Name: "www.cut.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"10.9.0.1:53"}, q, dnsutil.Fqdn(parent), nil, false, chain, &validated, nil, 0)

	if term == nil {
		t.Fatal("the zone-cut answer must produce a terminal result")
	}
	if !term.Validated {
		t.Fatalf("validated cross-zone-bundled answer at a secure cut must stay validated, got Validated=false EDE=%d (%s)",
			term.DNSSECEDE, dns.ExtendedErrorToString[term.DNSSECEDE])
	}
	if !term.DNSSECADSuppressed {
		t.Error("the AD-ineligible proof component must surface as the suppression mark (RFC 5155 §9.2)")
	}
	if term.DNSSECEDE != 0 {
		t.Errorf("a validated answer must not carry a DNSSEC failure EDE, got %d", term.DNSSECEDE)
	}
}

// TestProcessAnswerWithDNSSEC_ZoneCutHarvestsOnlyVerifiedDNAMEs pins the
// verified-records-only discipline across the un-folded zone cut: the
// parent-scoped serving strip keeps a sibling-zone DNAME (its signer is
// at-or-below the parent), but the cut's child keys never verified it —
// harvesting it would let a never-verified DNAME drive RFC 6672 §3.4.1
// synthesis persistently.  Only the child-verified DNAME may enter the
// cache; the injected one must synthesize nothing.
func TestProcessAnswerWithDNSSEC_ZoneCutHarvestsOnlyVerifiedDNAMEs(t *testing.T) {
	rootHintsOnce.Do(func() {})
	oldHints := rootHints
	rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
	t.Cleanup(func() { rootHints = oldHints })

	rr := newTestRecursive()
	rr.resolver.buildMsg = func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
	}
	rr.dnames = newDNAMECache()

	parent, child := "example", "cut.example"
	parentKey, parentPriv := genTestKey(parent, 257)
	childKey, childPriv := genTestKey(child, 256)
	evilKey, evilPriv := genTestKey("evil.example", 256)
	childDS := childKey.ToDS(dns.SHA256)

	parentHandler := func(_ context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) == 0 {
			return nsReply(msg, dns.RcodeNameError)
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		switch dns.RRToType(msg.Question[0]) {
		case dns.TypeDS:
			dsRRset := []dns.RR{childDS}
			resp.Answer = append(resp.Answer, childDS, signRRset(dsRRset, parent, parentPriv, parentKey.KeyTag()))
			resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: dnsutil.Fqdn(child), Class: dns.ClassINET, TTL: 300}, Ns: "ns." + dnsutil.Fqdn(child)})
			resp.Extra = append(resp.Extra, aRec("ns."+child, "10.9.0.2"))
		default:
			resp.Answer = append(resp.Answer, aRec("ns."+child, "10.9.0.2"))
		}
		return &transport.Result{Response: resp}
	}
	childHandler := func(_ context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) > 0 && dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
			resp := zdnsutil.SetReply(new(dns.Msg), msg)
			resp.Authoritative = true
			keyRRset := []dns.RR{childKey}
			resp.Answer = append(resp.Answer, childKey, signRRset(keyRRset, child, childPriv, childKey.KeyTag()))
			return &transport.Result{Response: resp}
		}
		return nsReply(msg, dns.RcodeNameError)
	}
	rr.resolver.queryClient = &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.9.0.1:53": parentHandler,
		"10.9.0.2:53": childHandler,
	}}

	// The answer: a child-signed CNAME and child-signed DNAME (verified by
	// the cut's keys) plus an attacker DNAME in a sibling zone — kept by the
	// parent-scoped strip, skipped unverified by the child-key validation.
	cname := &dns.CNAME{Hdr: dns.Header{Name: "www.cut.example.", Class: dns.ClassINET, TTL: 300}, Target: "x.sub.cut.example."}
	childDNAME := &dns.DNAME{Hdr: dns.Header{Name: "sub.cut.example.", Class: dns.ClassINET, TTL: 300}, Target: "alt.cut.example."}
	evilDNAME := &dns.DNAME{Hdr: dns.Header{Name: "evil.example.", Class: dns.ClassINET, TTL: 300}, Target: "ph.attacker.example.net."}
	msg := &dns.Msg{Answer: []dns.RR{
		cname, signRRset([]dns.RR{cname}, child, childPriv, childKey.KeyTag()),
		childDNAME, signRRset([]dns.RR{childDNAME}, child, childPriv, childKey.KeyTag()),
		evilDNAME, signRRset([]dns.RR{evilDNAME}, "evil.example", evilPriv, evilKey.KeyTag()),
	}}

	chain := &dnssecChain{zoneDNSKEYs: []*dns.DNSKEY{parentKey}}
	q := Question{Name: "www.cut.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, []string{"10.9.0.1:53"}, q, dnsutil.Fqdn(parent), nil, false, chain, &validated, nil, 0)

	if term == nil || !term.Validated {
		t.Fatalf("harness sanity: the cut must validate, got term=%v", term)
	}
	if synth, _, _ := rr.cachedDNAMECNAME(Question{Name: "a.evil.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); synth != nil {
		t.Errorf("never-verified sibling-zone DNAME entered the dnames cache — persistent RFC 6672 synthesis poisoning (%s → %s)", synth.Header().Name, synth.Target)
	}
	if synth, _, _ := rr.cachedDNAMECNAME(Question{Name: "x.sub.cut.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); synth == nil {
		t.Error("child-verified DNAME must be harvested for RFC 6672 §3.4.1 synthesis")
	}
}

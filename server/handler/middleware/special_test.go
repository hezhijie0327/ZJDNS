package middleware

import (
	"context"
	"testing"
	"zjdns/config"
	"zjdns/server/handler"
	"zjdns/zone"

	"codeberg.org/miekg/dns"
)

// specialMW builds the standalone Special middleware.
func specialMW() *Special {
	return &Special{}
}

// specialQctx builds the query context for a canonical qname queried by the
// given RR type (the fork carries the question type inside the RR).
func specialQctx(t *testing.T, qname string, rr dns.RR) *handler.QueryContext {
	t.Helper()
	rr.Header().Name = qname
	rr.Header().Class = dns.ClassINET
	req := new(dns.Msg)
	req.Question = []dns.RR{rr}
	return initQuestion(&handler.QueryContext{Req: req})
}

// TestSpecialDomain_Standalone verifies the registry handling works without
// any zone middleware on the chain — RFC 6761 §6 is resolver behaviour, not
// operator configuration.
func TestSpecialDomain_Standalone(t *testing.T) {
	nextCalled := false
	h := specialMW().Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))

	qctx := specialQctx(t, "some.test.", &dns.A{})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if nextCalled {
		t.Fatal("test. subname must be answered locally without a zone middleware")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("test. subname rcode = %v, want NXDOMAIN", qctx.Res)
	}
}

// TestSpecialDomain_Localhost verifies the §6.3 behaviour: address queries
// get the protocol-defined loopback answers (AA set), everything else an
// immediate NXDOMAIN — all without consulting the next handler.
func TestSpecialDomain_Localhost(t *testing.T) {
	z := specialMW()
	nextCalled := false
	h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))

	qctx := specialQctx(t, "localhost.", &dns.A{})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if nextCalled {
		t.Fatal("localhost A must be answered locally (RFC 6761 §6.3.4)")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeSuccess || len(qctx.Res.Answer) != 1 {
		t.Fatalf("localhost A: bad response %+v, want one answer", qctx.Res)
	}
	a, ok := qctx.Res.Answer[0].(*dns.A)
	if !ok || a.Addr.String() != "127.0.0.1" || !qctx.Res.Authoritative {
		t.Fatalf("localhost A answer = %+v, want 127.0.0.1 with AA", qctx.Res.Answer[0])
	}
	if a.Hdr.TTL != config.DefaultSpecialDomainTTL {
		t.Fatalf("localhost A TTL = %d, want %d", a.Hdr.TTL, config.DefaultSpecialDomainTTL)
	}

	qctx = specialQctx(t, "localhost.", &dns.AAAA{})
	_ = h.ServeDNS(context.Background(), qctx)
	aaaa, ok := qctx.Res.Answer[0].(*dns.AAAA)
	if !ok || aaaa.Addr.String() != "::1" {
		t.Fatalf("localhost AAAA answer = %v, want ::1", qctx.Res.Answer)
	}

	qctx = specialQctx(t, "localhost.", &dns.TXT{})
	_ = h.ServeDNS(context.Background(), qctx)
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("localhost TXT rcode = %v, want NXDOMAIN", qctx.Res)
	}

	// Names falling within .localhost are special too.
	qctx = specialQctx(t, "app.localhost.", &dns.A{})
	_ = h.ServeDNS(context.Background(), qctx)
	if nextCalled || qctx.Res == nil || len(qctx.Res.Answer) != 1 {
		t.Fatalf("app.localhost. A must answer 127.0.0.1 locally, got %+v", qctx.Res)
	}
}

// TestSpecialDomain_Negative verifies the §6.1/§6.2/§6.4 registries get an
// immediate NXDOMAIN without upstream resolution.
func TestSpecialDomain_Negative(t *testing.T) {
	names := []string{
		"test.", "any.test.", // §6.2
		"invalid.", "x.invalid.", // §6.4
		"4.3.2.1.10.in-addr.arpa.",      // §6.1: 10/8
		"5.4.3.2.16.172.in-addr.arpa.",  // §6.1: 172.16/12
		"31.172.in-addr.arpa.",          // §6.1: zone apex
		"9.8.7.6.168.192.in-addr.arpa.", // §6.1: 192.168/16
	}
	for _, name := range names {
		z := specialMW()
		h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			t.Errorf("%s: reached the next handler — must be denied locally", name)
			return nil
		}))
		qctx := specialQctx(t, name, &dns.PTR{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
			t.Errorf("%s: rcode = %v, want NXDOMAIN (RFC 6761)", name, qctx.Res)
		}
		// RFC 6303 §3: the resolver answers these zones authoritatively, and
		// RFC 2308 §2.1.1/§3: the SOA in the authority section is what makes
		// the denial negatively cacheable downstream.
		if qctx.Res != nil && !qctx.Res.Authoritative {
			t.Errorf("%s: NXDOMAIN must carry AA (RFC 6303 §3 authoritative denial)", name)
		}
		if qctx.Res != nil && !hasSOA(qctx.Res.Ns) {
			t.Errorf("%s: NXDOMAIN must carry an SOA for negative caching (RFC 2308 §2.1.1)", name)
		}
	}
}

// hasSOA reports whether the section contains an SOA record.
func hasSOA(section []dns.RR) bool {
	for _, rr := range section {
		if dns.RRToType(rr) == dns.TypeSOA {
			return true
		}
	}
	return false
}

// TestSpecialDomain_RFC6303Zones verifies the locally served zones of
// RFC 6303 §4 get a local NXDOMAIN — every one of them answers NXDOMAIN
// from public resolvers too, so the local denial is a pure fast-path.
func TestSpecialDomain_RFC6303Zones(t *testing.T) {
	names := []string{
		"0.in-addr.arpa.",               // 0/8
		"2.0.0.127.in-addr.arpa.",       // 127/8 loopback
		"127.in-addr.arpa.",             // zone apex
		"5.4.254.169.in-addr.arpa.",     // 169.254/16 link local
		"7.6.2.0.192.in-addr.arpa.",     // TEST-NET-1
		"9.8.100.51.198.in-addr.arpa.",  // TEST-NET-2
		"1.2.113.0.203.in-addr.arpa.",   // TEST-NET-3
		"255.255.255.255.in-addr.arpa.", // broadcast
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", // ::
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.", // ::1
		"x.y.d.f.ip6.arpa.",             // ULA fc00::/7
		"a.9.8.e.f.ip6.arpa.",           // fe80::/10 link local
		"db8.8.b.d.0.1.0.0.2.ip6.arpa.", // 2001:db8::/32
	}
	for _, name := range names {
		z := specialMW()
		h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			t.Errorf("%s: reached the next handler — RFC 6303 zone must be denied locally", name)
			return nil
		}))
		qctx := specialQctx(t, name, &dns.PTR{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
			t.Errorf("%s: rcode = %v, want NXDOMAIN (RFC 6303)", name, qctx.Res)
		}
	}
}

// TestSpecialDomain_OnionAndHomeArpa verifies RFC 7686 (.onion — MUST
// NXDOMAIN) and RFC 8375 (home.arpa. — MUST NOT forward, except the DS
// query with DO set whose denial proof must come from the parent).
func TestSpecialDomain_OnionAndHomeArpa(t *testing.T) {
	z := specialMW()
	nextCalled := false
	h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))

	for _, name := range []string{"onion.", "secret.onion.", "box.home.arpa.", "home.arpa."} {
		nextCalled = false
		qctx := specialQctx(t, name, &dns.A{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if nextCalled {
			t.Errorf("%s: reached the next handler — must be denied locally", name)
		}
		if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
			t.Errorf("%s: rcode = %v, want NXDOMAIN", name, qctx.Res)
		}
	}

	// RFC 8375 §4.4-B exception: DS + DO flows upstream for the proof.
	nextCalled = false
	qctx := specialQctx(t, "box.home.arpa.", &dns.DS{})
	qctx.ClientRequestedDNSSEC = true
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("DS+DO ServeDNS: %v", err)
	}
	if !nextCalled {
		t.Error("DS query with DO on home.arpa. must flow upstream (RFC 8375 §4.4-B)")
	}
	if qctx.Res != nil {
		t.Errorf("upstream-flowed DS query must not produce a local answer, got %+v", qctx.Res)
	}

	// DS without DO has no proof requirement — still denied locally.
	nextCalled = false
	qctx = specialQctx(t, "box.home.arpa.", &dns.DS{})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("DS-only ServeDNS: %v", err)
	}
	if nextCalled || qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Errorf("DS without DO: next=%t res=%v, want local NXDOMAIN", nextCalled, qctx.Res)
	}
}

// TestSpecialDomain_PublicReverseNotDenied verifies public reverse-mapping
// names are untouched by the 6303 additions: label boundaries must not
// swallow neighbouring zones (20.in-addr.arpa. is not 0.in-addr.arpa.).
func TestSpecialDomain_PublicReverseNotDenied(t *testing.T) {
	for _, name := range []string{
		"4.3.2.1.in-addr.arpa.",       // 1.2.3.4 — public
		"20.in-addr.arpa.",            // 20/8 — not 0/8 (boundary)
		"9.e.f.ip6.arpa.etc.example.", // suffix must be a suffix
	} {
		z := specialMW()
		nextCalled := false
		h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			nextCalled = true
			return nil
		}))
		qctx := specialQctx(t, name, &dns.PTR{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if !nextCalled {
			t.Errorf("%s: falsely treated as a locally served zone", name)
		}
	}
}

// TestSpecialDomain_ZoneRuleWins verifies the operator's zone rule takes
// precedence over the registry default — the RFC's "configuration option to
// enable upstream resolution" is the zone rule (§6.1.4/§6.2.4).  The
// precedence is expressed by the chain order: Zone wraps Special.
func TestSpecialDomain_ZoneRuleWins(t *testing.T) {
	evaluator := zone.New()
	if err := evaluator.LoadRules([]config.ZoneRule{
		{Name: "box.test.", Rcode: dns.RcodeSuccess, Answer: []config.ZoneRecord{
			{Name: "box.test.", Type: dns.TypeA, Content: "192.0.2.53"},
		}},
	}); err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	nextCalled := false
	h := (&Zone{evaluator: evaluator}).Wrap(
		specialMW().Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			nextCalled = true
			return nil
		})))

	qctx := specialQctx(t, "box.test.", &dns.A{})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if nextCalled {
		t.Error("next handler reached — the zone rule must win over the registry default")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeSuccess || len(qctx.Res.Answer) != 1 {
		t.Fatalf("zone-ruled test name answered %+v, want the rule's A record", qctx.Res)
	}
}

// TestSpecialDomain_ExampleNotSpecial verifies §6.5: the example domains are
// resolved normally — the RFC forbids caching servers from treating them as
// special.
func TestSpecialDomain_ExampleNotSpecial(t *testing.T) {
	for _, name := range []string{"example.com.", "www.example.org.", "a.example.net.", "deep.sub.example."} {
		z := specialMW()
		nextCalled := false
		h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			nextCalled = true
			return nil
		}))
		qctx := specialQctx(t, name, &dns.A{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if !nextCalled {
			t.Errorf("%s: answered locally — §6.5 says resolve normally", name)
		}
	}
}

// TestSpecialDomain_NonSpecialPasses verifies regular names are untouched.
func TestSpecialDomain_NonSpecialPasses(t *testing.T) {
	for _, name := range []string{"localhost.example.com.", "contest.", "invalid.example.", "arpa.test.example.com."} {
		z := specialMW()
		nextCalled := false
		h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			nextCalled = true
			return nil
		}))
		qctx := specialQctx(t, name, &dns.A{})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if !nextCalled {
			t.Errorf("%s: falsely treated as a special-use name", name)
		}
	}
}

// TestSpecialDomain_NonINClass_Delegates: the special-use registry (RFC 6761
// et al.) names IN-class data.  A CHAOS query for a registry name that no
// zone rule answered must fall through — the terminal refuses it — instead
// of receiving IN-class records in answer to a CHAOS question.
func TestSpecialDomain_NonINClass_Delegates(t *testing.T) {
	for _, name := range []string{"localhost.", "invalid.", "some.test."} {
		nextCalled := false
		h := specialMW().Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			nextCalled = true
			return nil
		}))
		req := new(dns.Msg)
		req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassCHAOS}}}
		qctx := initQuestion(&handler.QueryContext{Req: req})
		if err := h.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatalf("%s: ServeDNS: %v", name, err)
		}
		if !nextCalled || qctx.Res != nil {
			t.Errorf("%s: CHAOS query nextCalled=%v res=%v, want a pass-through", name, nextCalled, qctx.Res)
		}
	}
}

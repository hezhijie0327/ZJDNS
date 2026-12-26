package resolver

// RFC 6672 DNAME handling: §2.2/§3.4 CNAME synthesis in the CNAME-chain
// walker (audit item F4) and the RFC 4035 §5.5 CD-bit gate on enforce-mode
// bogus answers (audit item #6).

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/lrumap"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func dnameRec(owner, target string, ttl uint32) *dns.DNAME {
	return &dns.DNAME{
		Hdr:    dns.Header{Name: dnsutil.Fqdn(owner), Class: dns.ClassINET, TTL: ttl},
		Target: dnsutil.Fqdn(target),
	}
}

// ── synthesizeDNAMECNAME: §2.2 substitution rules ────────────────────────────

// TestSynthesizeDNAMECNAME_Table1 replays the RFC 6672 §2.2 Table 1
// substitution cases against the synthesis helper.
func TestSynthesizeDNAMECNAME_Table1(t *testing.T) {
	cases := []struct {
		qname  string
		owner  string
		target string
		want   string // synthesized CNAME target; "" = no synthesis
	}{
		{"com.", "example.com.", "example.net.", ""},         // no match
		{"example.com.", "example.com.", "example.net.", ""}, // [0] owner never redirects
		{"a.example.com.", "example.com.", "example.net.", "a.example.net."},
		{"a.b.example.com.", "example.com.", "example.net.", "a.b.example.net."},
		{"ab.example.com.", "b.example.com.", "example.net.", ""}, // whole labels only
		{"foo.example.com.", "example.com.", "example.net.", "foo.example.net."},
		{"a.x.example.com.", "x.example.com.", "example.net.", "a.example.net."},
		{"a.example.com.", "example.com.", "y.example.net.", "a.y.example.net."},
	}
	for _, c := range cases {
		answer := []dns.RR{dnameRec(c.owner, c.target, 300)}
		q := Question{Name: c.qname, Qtype: dns.TypeA, Qclass: dns.ClassINET}
		synth, yx := synthesizeDNAMECNAME(answer, q)
		if yx {
			t.Errorf("%s: unexpected YXDOMAIN", c.qname)
		}
		if c.want == "" {
			if synth != nil {
				t.Errorf("%s: synthesized %v, want no match", c.qname, synth)
			}
			continue
		}
		if synth == nil || !strings.EqualFold(synth.Target, c.want) {
			t.Errorf("%s: synthesized target = %v, want %s", c.qname, synth, c.want)
		}
	}
}

// TestSynthesizeDNAMECNAME_InheritsDNAMEMeta pins §3.4 synthesis fidelity:
// owner is the queried name and the TTL comes from the DNAME record.
func TestSynthesizeDNAMECNAME_InheritsDNAMEMeta(t *testing.T) {
	answer := []dns.RR{dnameRec("example.test.", "target.example.net.", 77)}
	synth, _ := synthesizeDNAMECNAME(answer, Question{Name: "a.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if synth == nil {
		t.Fatal("expected a synthesized CNAME")
	}
	if !strings.EqualFold(synth.Header().Name, "a.example.test.") {
		t.Errorf("owner = %s, want the queried name", synth.Header().Name)
	}
	if synth.Header().TTL != 77 {
		t.Errorf("TTL = %d, want the DNAME's 77", synth.Header().TTL)
	}
}

// TestSynthesizeDNAMECNAME_LongestOwnerWins picks the closest (longest)
// matching owner when several DNAMEs of one answer match.
func TestSynthesizeDNAMECNAME_LongestOwnerWins(t *testing.T) {
	answer := []dns.RR{
		dnameRec("example.test.", "far.example.net.", 300),
		dnameRec("b.example.test.", "near.example.net.", 300),
	}
	synth, _ := synthesizeDNAMECNAME(answer, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if synth == nil || !strings.EqualFold(synth.Target, "a.near.example.net.") {
		t.Fatalf("synthesized = %v, want a.near.example.net. (longest owner)", synth)
	}
}

// TestSynthesizeDNAMECNAME_OverflowYXDOMAIN pins RFC 6672 §2.2: a
// substitution beyond the RFC 1035 §2.3.4 255-octet name limit yields
// YXDOMAIN instead of a synthesized CNAME.
func TestSynthesizeDNAMECNAME_OverflowYXDOMAIN(t *testing.T) {
	// Target of 253 string bytes + the "a." prefix = 255 string bytes →
	// 256 wire octets (string + root label) — one past the limit.
	longTarget := strings.Repeat("t", 63) + "." + strings.Repeat("u", 62) + "." + strings.Repeat("v", 62) + "." + strings.Repeat("w", 62) + "."
	answer := []dns.RR{dnameRec("example.test.", longTarget, 300)}
	synth, yx := synthesizeDNAMECNAME(answer, Question{Name: "a.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if !yx {
		t.Fatalf("expected YXDOMAIN for the overlong substitution (%d wire octets)", len("a."+longTarget)+1)
	}
	if synth != nil {
		t.Fatalf("no CNAME must be synthesized on overflow, got %v", synth)
	}
	// Border: prefix "a." + 252-char target = 254 string bytes → exactly 255
	// wire octets (string + root label) — still synthesizes.
	name255 := strings.Repeat("a", 62) + "." + strings.Repeat("b", 62) + "." + strings.Repeat("c", 62) + "." + strings.Repeat("d", 62) + "."
	if len("a."+name255)+1 != maxSynthesizedNameLength {
		t.Fatalf("border fixture synthesizes to %d octets on the wire, want %d", len("a."+name255)+1, maxSynthesizedNameLength)
	}
	answer = []dns.RR{dnameRec("example.test.", name255, 300)}
	if synth, yx = synthesizeDNAMECNAME(answer, Question{Name: "a.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); yx || synth == nil {
		t.Fatalf("255-octet substitution must synthesize: synth=%v yx=%t", synth, yx)
	}
}

// TestFindChainStep_DNAMESynthesis exercises the walker-level hook: a bare
// DNAME (no CNAME at the qname) yields the synthesized CNAME as the next
// chain step; a CNAME at the qname still wins unchanged.
func TestFindChainStep_DNAMESynthesis(t *testing.T) {
	// Bare DNAME → synthesized CNAME.
	answer := []dns.RR{dnameRec("b.example.test.", "target.example.net.", 300)}
	next, hasTarget, yx := findChainStep(answer, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if yx || hasTarget {
		t.Fatalf("yx=%t hasTarget=%t, want false/false", yx, hasTarget)
	}
	if next == nil || !strings.EqualFold(next.Target, "a.target.example.net.") {
		t.Fatalf("next = %v, want synthesized a.target.example.net.", next)
	}

	// Received CNAME keeps precedence — no synthesis on top of it.
	answer = append(answer, cnameRec("a.b.example.test.", "plain.example.net."))
	next, _, _ = findChainStep(answer, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if !strings.EqualFold(next.Target, "plain.example.net.") {
		t.Fatalf("next = %v, want the received CNAME target", next)
	}

	// qname == DNAME owner: the owner is never redirected.
	answer = []dns.RR{dnameRec("b.example.test.", "target.example.net.", 300)}
	next, _, _ = findChainStep(answer, Question{Name: "b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if next != nil {
		t.Fatalf("qname == DNAME owner must not synthesize, got %v", next)
	}
}

// ── Chain integration: bare DNAME answer walks through the synthesized hop ──

// TestResolveInner_BareDNAMESynthesizesCNAME drives a full two-hop chain
// against a scripted authority that answers the first hop with a bare DNAME
// (RFC 6672 §3.1: some authorities emit the TTL-0 synthesized CNAME that gets
// dropped en route): the client-visible chain must contain the synthesized
// CNAME plus the followed target's answer.
func TestResolveInner_BareDNAMESynthesizesCNAME(t *testing.T) {
	rootHintsLoaded.Store(true)
	oldHints := rootHints
	rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
	t.Cleanup(func() { rootHints = oldHints })

	rootHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		qname := ""
		qtype := uint16(0)
		if len(msg.Question) > 0 {
			qname = msg.Question[0].Header().Name
			qtype = dns.RRToType(msg.Question[0])
		}
		if qtype == dns.TypeDNSKEY {
			return nsReply(msg, dns.RcodeSuccess)
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		if strings.HasSuffix(qname, ".net.") {
			resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "net.", Class: dns.ClassINET, TTL: 300}, Ns: "ns.net."})
			resp.Extra = append(resp.Extra, aRec("ns.net.", "10.9.0.3"))
		} else {
			resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 300}, Ns: "ns.test."})
			resp.Extra = append(resp.Extra, aRec("ns.test.", "10.9.0.2"))
		}
		return &transport.Result{Response: resp}
	}
	// The test. authority answers the queried name with a bare DNAME at the
	// b.example.test. cut — no synthesized CNAME (§2.4 dropped en route).
	testHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		qname := ""
		qtype := uint16(0)
		if len(msg.Question) > 0 {
			qname = msg.Question[0].Header().Name
			qtype = dns.RRToType(msg.Question[0])
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		if qtype == dns.TypeA && strings.EqualFold(qname, "a.b.example.test.") {
			resp.Answer = append(resp.Answer, dnameRec("b.example.test.", "target.example.net.", 300))
			return &transport.Result{Response: resp}
		}
		// Empty non-terminals / misses: authoritative NODATA.
		resp.Ns = append(resp.Ns, &dns.SOA{Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 900}, Minttl: 60})
		return &transport.Result{Response: resp}
	}
	netHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		qname := ""
		qtype := uint16(0)
		if len(msg.Question) > 0 {
			qname = msg.Question[0].Header().Name
			qtype = dns.RRToType(msg.Question[0])
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		if qtype == dns.TypeA && strings.EqualFold(qname, "a.target.example.net.") {
			resp.Answer = append(resp.Answer, aRec("a.target.example.net.", "192.0.2.55"))
			return &transport.Result{Response: resp}
		}
		resp.Ns = append(resp.Ns, &dns.SOA{Hdr: dns.Header{Name: "net.", Class: dns.ClassINET, TTL: 900}, Minttl: 60})
		return &transport.Result{Response: resp}
	}

	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.9.0.1:53": rootHandler,
		"10.9.0.2:53": testHandler,
		"10.9.0.3:53": netHandler,
	}}
	ednsHandler, _ := edns.NewHandler(config.ECSConfig{})
	r := &Resolver{
		queryClient: client,
		edns:        ednsHandler,
		buildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
		},
		validator: &Validator{Crypto: dnssec.NewCryptoValidator(nil), Poisonguard: &defense.Detector{}},
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64)},
	}
	r.recursive.resolver = r
	c := &Chaser{resolver: r}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qr := c.resolveInner(ctx, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("resolve failed: %v", qr.Err)
	}
	if len(qr.Answer) != 2 {
		t.Fatalf("answer = %d records, want synthesized CNAME + A: %v", len(qr.Answer), qr.Answer)
	}
	cname, ok := qr.Answer[0].(*dns.CNAME)
	if !ok {
		t.Fatalf("answer[0] = %T, want the synthesized CNAME", qr.Answer[0])
	}
	if !strings.EqualFold(cname.Header().Name, "a.b.example.test.") || !strings.EqualFold(cname.Target, "a.target.example.net.") {
		t.Errorf("synthesized CNAME = %s → %s, want a.b.example.test. → a.target.example.net.", cname.Header().Name, cname.Target)
	}
	if cname.Header().TTL != 300 {
		t.Errorf("synthesized TTL = %d, want the DNAME's 300", cname.Header().TTL)
	}
	a, ok := qr.Answer[1].(*dns.A)
	if !ok || a.Addr.String() != "192.0.2.55" {
		t.Fatalf("answer[1] = %v, want A 192.0.2.55 at the followed target", qr.Answer[1])
	}
}

// TestResolveInner_DNAMEOverflowYXDOMAIN pins the §2.4 overflow path at the
// chain level: the walk fails with YXDOMAIN (rcode 6) carrying the DNAME as
// the proof record.
func TestResolveInner_DNAMEOverflowYXDOMAIN(t *testing.T) {
	// 253 string bytes + the "a." prefix → 256 wire octets, one past the limit.
	longTarget := strings.Repeat("t", 63) + "." + strings.Repeat("u", 62) + "." + strings.Repeat("v", 62) + "." + strings.Repeat("w", 62) + "."
	rootHintsLoaded.Store(true)
	oldHints := rootHints
	rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
	t.Cleanup(func() { rootHints = oldHints })

	rootHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) > 0 && dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
			return nsReply(msg, dns.RcodeSuccess)
		}
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 300}, Ns: "ns.test."})
		resp.Extra = append(resp.Extra, aRec("ns.test.", "10.9.0.2"))
		return &transport.Result{Response: resp}
	}
	testHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		if len(msg.Question) > 0 && dns.RRToType(msg.Question[0]) == dns.TypeA &&
			strings.EqualFold(msg.Question[0].Header().Name, "a.b.example.test.") {
			resp.Answer = append(resp.Answer, dnameRec("b.example.test.", longTarget, 300))
			return &transport.Result{Response: resp}
		}
		resp.Ns = append(resp.Ns, &dns.SOA{Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 900}, Minttl: 60})
		return &transport.Result{Response: resp}
	}

	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.9.0.1:53": rootHandler,
		"10.9.0.2:53": testHandler,
	}}
	ednsHandler, _ := edns.NewHandler(config.ECSConfig{})
	r := &Resolver{
		queryClient: client,
		edns:        ednsHandler,
		buildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
		},
		validator: &Validator{Crypto: dnssec.NewCryptoValidator(nil), Poisonguard: &defense.Detector{}},
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64)},
	}
	r.recursive.resolver = r
	c := &Chaser{resolver: r}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qr := c.resolveInner(ctx, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("YXDOMAIN is a chain result, not an error: %v", qr.Err)
	}
	if qr.Rcode != dns.RcodeYXDomain {
		t.Fatalf("rcode = %s, want YXDOMAIN (RFC 6672 §2.2)", dns.RcodeToString[qr.Rcode])
	}
	if len(qr.Answer) == 0 {
		t.Fatal("the DNAME proof record must ride along")
	}
	if _, ok := qr.Answer[0].(*dns.DNAME); !ok {
		t.Fatalf("answer[0] = %T, want the DNAME proof", qr.Answer[0])
	}
}

// ── RFC 4035 §5.5: CD=1 receives the full response on bogus ─────────────────

// TestProcessAnswerWithDNSSEC_CDBitServesBogus pins audit item #6: with
// dnssec_enforce on, a validation failure fails closed (Err → SERVFAIL) for
// CD=0, while a CD=1 query receives the full response — no AD assertion
// (Validated=false) and the bogus-class DNSSECEDE that keeps it out of every
// cache (resolver.DNSSECCacheable).
func TestProcessAnswerWithDNSSEC_CDBitServesBogus(t *testing.T) {
	r := newPrefetchTestRecursive(&fakeNSClient{handlers: map[string]nsScriptHandler{}})
	r.dnssecEnforce = true

	// A chain that claims a secure delegation (childDS) whose answer never
	// validates: isDNSSECValid fails with the DNSBogus EDE.
	chain := &dnssecChain{childDS: []*dns.DS{{KeyTag: 1, Algorithm: dns.ECDSAP256SHA256, DigestType: dns.SHA256, Digest: "010203"}}}
	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Answer: []dns.RR{
			&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.10")},
		},
	}
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	ecsResponse := &edns.ECSOption{Family: 1}

	// CD=0: enforce turns the bogus answer into an error (SERVFAIL upstream).
	validated := false
	termRes := r.processAnswerWithDNSSEC(context.Background(), response, nil, q, "example.com.", nil, false, false, chain, &validated, ecsResponse, 0)
	if termRes == nil || termRes.Err == nil {
		t.Fatal("CD=0 enforce must fail closed on a bogus answer")
	}

	// CD=1: the full response is served — no error, no AD assertion.
	response2 := &dns.Msg{Rcode: dns.RcodeSuccess, Answer: []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.10")},
	}}
	chain2 := &dnssecChain{childDS: []*dns.DS{{KeyTag: 1, Algorithm: dns.ECDSAP256SHA256, DigestType: dns.SHA256, Digest: "010203"}}}
	qcd := q
	qcd.CD = true
	validated2 := false
	termRes = r.processAnswerWithDNSSEC(context.Background(), response2, nil, qcd, "example.com.", nil, false, false, chain2, &validated2, ecsResponse, 0)
	if termRes == nil {
		t.Fatal("CD=1 must produce a terminal result")
	}
	if termRes.Err != nil {
		t.Fatalf("CD=1 must receive the full response, got error: %v", termRes.Err)
	}
	if termRes.Validated {
		t.Error("bogus data must not be marked Validated (no AD assertion)")
	}
	if termRes.DNSSECEDE != dns.ExtendedErrorDNSBogus {
		t.Errorf("DNSSECEDE = %d, want DNSBogus(%d)", termRes.DNSSECEDE, dns.ExtendedErrorDNSBogus)
	}
	if len(termRes.Answer) != 1 {
		t.Errorf("answer = %d records, want the full upstream data", len(termRes.Answer))
	}
	// The store path must skip the unvalidated data (the existing
	// don't-cache mechanism: DNSSECCacheable over the bogus EDE).
	if DNSSECCacheable(termRes.Validated, termRes.DNSSECEDE) {
		t.Error("CD-served bogus data must be non-cacheable")
	}
}

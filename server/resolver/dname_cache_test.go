package resolver

// RFC 6672 §3.4.1 step 1: the resolver-side cache of validated DNAME RRsets
// harvested from walk answers, and the chain-step synthesis from a cached
// DNAME when the current answer carries none (the in-answer path is covered
// by dname_synthesis_test.go).

import (
	"context"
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

// harvestAnswer builds a validated-answer fixture: a DNAME RRset with its
// RRSIG (signed by the zone key so SigValidityCap keeps the DNAME's TTL).
func harvestAnswer(t *testing.T, owner, target, zone string, ttl uint32) ([]dns.RR, *dns.DNSKEY) {
	t.Helper()
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	d := dnameRec(owner, target, ttl)
	sig := signRRset([]dns.RR{d}, zone, zskPriv, zsk.KeyTag())
	return []dns.RR{d, sig}, zsk
}

func newDNAMETestRecursive(t *testing.T) *Recursive {
	t.Helper()
	rr := newTestRecursive()
	rr.dnames = newDNAMECache()
	return rr
}

// TestHarvestDNAMEs_ValidatedOnly pins the harvest gate: only validated,
// TTL-carrying DNAME RRsets are indexed — unvalidated answers and TTL-0
// records never reach the cache.
func TestHarvestDNAMEs_ValidatedOnly(t *testing.T) {
	rr := newDNAMETestRecursive(t)
	answer, _ := harvestAnswer(t, "b.example.test.", "target.example.net.", "example.test.", 300)

	rr.harvestDNAMEs(answer, "example.test.", false)
	if got := rr.dnames.Len(); got != 0 {
		t.Fatalf("unvalidated answer harvested %d entries, want 0", got)
	}

	rr.harvestDNAMEs(answer, "example.test.", true)
	if got := rr.dnames.Len(); got != 1 {
		t.Fatalf("validated answer harvested %d entries, want 1", got)
	}
	e, ok := rr.dnames.Get(dnameCacheKey{owner: "b.example.test.", class: dns.ClassINET})
	if !ok {
		t.Fatal("harvested entry missing")
	}
	if e.target != "target.example.net." || e.zone != "example.test." {
		t.Fatalf("entry = %+v, want target/zone from the harvest", e)
	}
	if len(e.proof) < 2 {
		t.Fatalf("proof = %d records, want the DNAME + its RRSIG", len(e.proof))
	}

	// TTL-0 DNAME: stale before it could be used — never harvested.
	zero, _ := harvestAnswer(t, "c.example.test.", "target.example.net.", "example.test.", 0)
	rr.harvestDNAMEs(zero, "example.test.", true)
	if got := rr.dnames.Len(); got != 1 {
		t.Fatalf("TTL-0 DNAME harvested, entries = %d, want 1", got)
	}
}

// TestCachedDNAMECNAME_Substitution pins the §3.4.1 lookup rules: closest
// ancestor owner wins, the owner itself is never redirected, an expired
// entry is a miss, and an entry never applies outside the zone it was
// validated in.
func TestCachedDNAMECNAME_Substitution(t *testing.T) {
	rr := newDNAMETestRecursive(t)
	answer, _ := harvestAnswer(t, "b.example.test.", "target.example.net.", "example.test.", 300)
	rr.harvestDNAMEs(answer, "example.test.", true)
	shallower, _ := harvestAnswer(t, "example.test.", "far.example.net.", "example.test.", 300)
	rr.harvestDNAMEs(shallower, "example.test.", true)

	// Closest (longest) matching owner wins.
	cname, proof, yx := rr.cachedDNAMECNAME(Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	if yx || cname == nil {
		t.Fatalf("cname=%v yx=%v, want synthesis from the closest cached DNAME", cname, yx)
	}
	if !strings.EqualFold(cname.Target, "a.target.example.net.") {
		t.Fatalf("synthesized target = %s, want a.target.example.net. (closest owner)", cname.Target)
	}
	if cname.Header().TTL != 300 {
		t.Fatalf("synthesized TTL = %d, want the DNAME's 300", cname.Header().TTL)
	}
	if len(proof) == 0 {
		t.Fatal("the cached proof records must ride along")
	}

	// An isolated entry never redirects its own owner (RFC 6672 §2.2
	// Table 1: QNAME == owner → no match).  Note b.example.test. queried
	// against the cache ABOVE still synthesizes — from the SHALLOWER
	// example.test. entry, which legitimately owns everything below it.
	iso := newDNAMETestRecursive(t)
	isoAnswer, _ := harvestAnswer(t, "b.example.test.", "target.example.net.", "example.test.", 300)
	iso.harvestDNAMEs(isoAnswer, "example.test.", true)
	if cname, _, yx = mustCached(iso, Question{Name: "b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); cname != nil || yx {
		t.Fatalf("owner redirect synthesized %v yx=%v, want a miss", cname, yx)
	}

	// Outside the validated zone: no application.
	if cname, _, _ = mustCached(rr, Question{Name: "a.b.other.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); cname != nil {
		t.Fatalf("cached DNAME from example.test. must not apply to other.test.: %v", cname)
	}

	// Expired entry: a miss (lazy expiry) — isolated cache so the fresh
	// example.test. entries above cannot answer for the same subtree.
	exp := newDNAMETestRecursive(t)
	exp.dnames.Set(dnameCacheKey{owner: "expired.example.test.", class: dns.ClassINET}, &dnameEntry{
		owner: "expired.example.test.", target: "x.example.net.", class: dns.ClassINET,
		zone: "example.test.", ts: logNowUnixTest() - 10, ttl: 5,
	})
	if cname, _, yx = mustCached(exp, Question{Name: "a.expired.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}); cname != nil || yx {
		t.Fatalf("expired cached DNAME synthesized %v yx=%v", cname, yx)
	}
}

// mustCached is a small adapter so the multi-assert test above stays linear.
func mustCached(rr *Recursive, q Question) (*dns.CNAME, []dns.RR, bool) {
	return rr.cachedDNAMECNAME(q)
}

func logNowUnixTest() int64 {
	return time.Now().Unix()
}

// TestSynthesizeFromDNAME_Overflow pins the §2.4 overflow on the shared
// substitution helper used by both the in-answer and the cached path.
func TestSynthesizeFromDNAME_Overflow(t *testing.T) {
	longTarget := strings.Repeat("t", 63) + "." + strings.Repeat("u", 62) + "." + strings.Repeat("v", 62) + "." + strings.Repeat("w", 62) + "."
	cname, yx := synthesizeFromDNAME("example.test.", longTarget, dns.ClassINET, 300, "a.example.test.")
	if !yx || cname != nil {
		t.Fatalf("overlong substitution: cname=%v yx=%v, want YXDOMAIN", cname, yx)
	}
	if cname, yx = synthesizeFromDNAME("example.test.", "example.net.", dns.ClassINET, 300, "a.example.test."); yx || cname == nil {
		t.Fatalf("normal substitution: cname=%v yx=%v, want a CNAME", cname, yx)
	}
}

// ── Chain integration: a cached DNAME alone drives the chain ────────────────

// TestResolveInner_CachedDNAMEAloneSynthesizes drives a two-hop chain where
// the authority answers the first hop with plain authoritative NODATA (no
// DNAME in the answer): the chain must synthesize the redirection from the
// pre-seeded validated DNAME cache (RFC 6672 §3.4.1 step 1) and complete at
// the target.
func TestResolveInner_CachedDNAMEAloneSynthesizes(t *testing.T) {
	rootHintsLoaded.Store(true)
	oldHints := rootHints
	rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
	t.Cleanup(func() { rootHints = oldHints })

	rootHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		qname, qtype := "", uint16(0)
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
	// The test. authority answers with authoritative NODATA — no CNAME, no
	// DNAME.  Only the harvested cache knows the b.example.test. redirect.
	testHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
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
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64), dnames: newDNAMECache()},
	}
	r.recursive.resolver = r
	// Seed the cache the way a previous walk's harvest would have.
	answer, _ := harvestAnswer(t, "b.example.test.", "target.example.net.", "test.", 300)
	r.recursive.harvestDNAMEs(answer, "test.", true)
	c := &Chaser{resolver: r}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qr := c.resolveInner(ctx, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("resolve failed: %v", qr.Err)
	}
	var synth *dns.CNAME
	for _, rr := range qr.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && strings.EqualFold(cn.Header().Name, "a.b.example.test.") {
			synth = cn
		}
	}
	if synth == nil {
		t.Fatalf("no synthesized CNAME in answer: %v", qr.Answer)
	}
	if !strings.EqualFold(synth.Target, "a.target.example.net.") {
		t.Fatalf("synthesized CNAME = %s, want redirect to a.target.example.net.", synth.Target)
	}
	found := false
	for _, rr := range qr.Answer {
		if a, ok := rr.(*dns.A); ok && a.Addr.String() == "192.0.2.55" {
			found = true
		}
	}
	if !found {
		t.Fatalf("target A record missing from chain answer: %v", qr.Answer)
	}
}

// TestResolveInner_CachedDNAMELoopDetected pins the loop protection through
// the cached path: two cached DNAMEs redirecting into each other must trip
// the chain's visited-name detection, not spin.
func TestResolveInner_CachedDNAMELoopDetected(t *testing.T) {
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
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64), dnames: newDNAMECache()},
	}
	r.recursive.resolver = r
	// Two cached DNAMEs redirecting into each other's subtrees.
	fst, _ := harvestAnswer(t, "b.example.test.", "a.example.test.", "test.", 300)
	r.recursive.harvestDNAMEs(fst, "test.", true)
	snd, _ := harvestAnswer(t, "a.example.test.", "b.example.test.", "test.", 300)
	r.recursive.harvestDNAMEs(snd, "test.", true)
	c := &Chaser{resolver: r}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qr := c.resolveInner(ctx, Question{Name: "x.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err == nil || !strings.Contains(qr.Err.Error(), "CNAME loop detected") {
		t.Fatalf("cached-DNAME ping-pong must trip loop detection, got err=%v", qr.Err)
	}
}

// TestResolveInner_CachedDNAMEOverflowYXDOMAIN pins §2.4 on the cached path:
// a cached DNAME whose substitution overflows the 255-octet limit fails the
// chain with YXDOMAIN, carrying the cached DNAME + RRSIGs as the proof.
func TestResolveInner_CachedDNAMEOverflowYXDOMAIN(t *testing.T) {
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
		recursive: &Recursive{delegations: lrumap.New[string, *delegationEntry](64), dnames: newDNAMECache()},
	}
	r.recursive.resolver = r
	answer, _ := harvestAnswer(t, "b.example.test.", longTarget, "test.", 300)
	r.recursive.harvestDNAMEs(answer, "test.", true)
	c := &Chaser{resolver: r}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	qr := c.resolveInner(ctx, Question{Name: "a.b.example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("YXDOMAIN is a chain result, not an error: %v", qr.Err)
	}
	if qr.Rcode != dns.RcodeYXDomain {
		t.Fatalf("rcode = %s, want YXDOMAIN (RFC 6672 §2.2, cached-path)", dns.RcodeToString[qr.Rcode])
	}
	if len(qr.Answer) == 0 {
		t.Fatal("the cached DNAME proof records must ride along")
	}
	if _, ok := qr.Answer[0].(*dns.DNAME); !ok {
		t.Fatalf("answer[0] = %T, want the cached DNAME proof", qr.Answer[0])
	}
}

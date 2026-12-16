package resolver

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
)

// newTestRecursiveWithHelpers creates a minimal Recursive for testing helpers.
func newTestRecursiveWithHelpers() *Recursive {
	return &Recursive{delegations: lrumap.New[string, *delegationEntry](10000)}
}

// ── applyQnameMinimisation ──────────────────────────────────────────────────

func TestApplyQnameMinimisation_Disabled(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	got, steps := r.applyQnameMinimisation(q, "www.example.com.", "example.com.", false, 0)
	if got.Name != q.Name {
		t.Errorf("expected unchanged question when disabled, got %s", got.Name)
	}
	if steps != 0 {
		t.Errorf("expected 0 steps, got %d", steps)
	}
}

func TestApplyQnameMinimisation_FirstStep(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	got, steps := r.applyQnameMinimisation(q, "www.example.com.", ".", true, 0)
	if got.Name == q.Name {
		t.Errorf("expected minimised name, got same name %s", got.Name)
	}
	if steps != 1 {
		t.Errorf("expected 1 step, got %d", steps)
	}
	if got.Qtype != dns.TypeA {
		t.Errorf("expected minimisation qtype=A, got %d", got.Qtype)
	}
}

func TestApplyQnameMinimisation_StepIncrements(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	// Step 0: from root, expose first label → step increments
	_, steps := r.applyQnameMinimisation(q, "www.example.com.", ".", true, 0)
	if steps != 1 {
		t.Errorf("step 0 should increment to 1, got %d", steps)
	}
	// With a deep qname, early steps keep incrementing
	qDeep := Question{Name: "a.b.c.d.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	_, steps2 := r.applyQnameMinimisation(qDeep, "a.b.c.d.example.com.", ".", true, 1)
	if steps2 != 2 {
		t.Errorf("step 1 should increment to 2, got %d", steps2)
	}
}

func TestApplyQnameMinimisation_DSQueryPreservesQtype(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	q := Question{Name: "example.com.", Qtype: dns.TypeDS, Qclass: dns.ClassINET}
	got, _ := r.applyQnameMinimisation(q, "example.com.", ".", true, 0)
	if got.Qtype != dns.TypeDS {
		t.Errorf("expected DS qtype preserved, got %d", got.Qtype)
	}
}

// ── collectBestNSMatch ──────────────────────────────────────────────────────

func TestCollectBestNSMatch_FindsNS(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	bestMatch, nsRecords, shouldContinue, termRes := r.collectBestNSMatch(
		resp, "com.", "www.example.com", "www.example.com.", "www.example.com.", false, false, false, nil, nil,
	)
	if shouldContinue {
		t.Error("should not continue")
	}
	if termRes != nil {
		t.Error("should not return terminal result")
	}
	if bestMatch != "example.com." {
		t.Errorf("expected bestMatch=example.com., got %s", bestMatch)
	}
	if len(nsRecords) != 1 {
		t.Errorf("expected 1 NS record, got %d", len(nsRecords))
	}
}

func TestCollectBestNSMatch_LongestMatch(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "com.", Class: dns.ClassINET}, Ns: "a.gtld-servers.net."},
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	bestMatch, nsRecords, _, _ := r.collectBestNSMatch(
		resp, ".", "www.example.com", "www.example.com.", "www.example.com.", false, false, false, nil, nil,
	)
	if bestMatch != "example.com." {
		t.Errorf("expected longest match example.com., got %s", bestMatch)
	}
	if len(nsRecords) != 1 {
		t.Errorf("expected 1 NS record (longest match only), got %d", len(nsRecords))
	}
}

func TestCollectBestNSMatch_NoMatchReturnsTerminal(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}},
		},
	}
	_, _, shouldContinue, termRes := r.collectBestNSMatch(
		resp, ".", "www.other.com", "www.other.com.", "www.other.com.", false, true, false,
		&edns.ECSOption{Family: 1, Address: net.IPv4(192, 0, 2, 1)}, &dnssecChain{},
	)
	if shouldContinue {
		t.Error("should not continue when qnameMinimise=false")
	}
	if termRes == nil {
		t.Fatal("should return terminal result when no NS match")
	}
}

// ── resolveNextNameservers ──────────────────────────────────────────────────

// TestResolveNextNameservers_SkipsInBailiwickNoGlue guards against circular
// in-bailiwick NS resolution: resolving ns1.example.com to enter example.com
// requires querying example.com's servers, whose addresses are exactly what
// is being resolved.  With no cache and no glue the delegation is
// unreachable — the walk must fail cleanly instead of recursing into itself
// until the depth limit.  r.resolver is intentionally nil here: reaching
// resolveNSAddressesConcurrent would nil-panic, so the test proves the guard
// fires before any NS-address walk is attempted.
func TestResolveNextNameservers_SkipsInBailiwickNoGlue(t *testing.T) {
	r := newTestRecursiveWithHelpers() // cache nil, resolver nil
	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns2.example.com."},
	}

	res := r.resolveNextNameservers(context.Background(), nsRecords, &dns.Msg{}, "www.example.com.", "com.", 0, false)
	if len(res.addrs) != 0 {
		t.Fatalf("expected no addresses for glue-less in-bailiwick NS, got %v", res.addrs)
	}
	if res.source != "" {
		t.Fatalf("expected empty source, got %q", res.source)
	}
}

// TestResolveNextNameservers_UsesInBailiwickGlue verifies the glue path still
// serves in-bailiwick NS names — the skip guard must only apply to names with
// neither cache nor glue.
func TestResolveNextNameservers_UsesInBailiwickGlue(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
	}
	resp := &dns.Msg{
		Extra: []dns.RR{
			&dns.A{Hdr: dns.Header{Name: "ns1.example.com.", Class: dns.ClassINET}, Addr: netip.MustParseAddr("192.0.2.1")},
		},
	}

	res := r.resolveNextNameservers(context.Background(), nsRecords, resp, "www.example.com.", "com.", 0, false)
	if len(res.addrs) != 1 {
		t.Fatalf("expected 1 glue address, got %v", res.addrs)
	}
	if res.source != "glue" {
		t.Fatalf("expected source=glue, got %q", res.source)
	}
}

// TestResolveNextNameservers_IgnoresNonUsableFamilyCache pins the
// address-family contract on the walk's NS-name path: an AAAA-only cache entry
// must not read as the name being addressed on an IPv4-only host — the walk
// then carried v6 addresses to the query-time filter and lost every one of
// them (IPv4-only makerworld.com.cn fast SERVFAIL, 2026-12).  The name falls
// through as uncovered; the in-bailiwick guard skips it, so the decision is
// observable without a network.  A dual-stack host keeps the addresses.
func TestResolveNextNameservers_IgnoresNonUsableFamilyCache(t *testing.T) {
	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
	}
	cases := []struct {
		family string
		want   []string
	}{
		{family: "ipv4", want: nil},
		{family: "ipv6", want: []string{"[2001:db8::1]:53"}},
		{family: "dual", want: []string{"[2001:db8::1]:53"}},
	}
	for _, c := range cases {
		t.Run(c.family, func(t *testing.T) {
			r := newTestRecursive()
			r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
			r.addressFamily = c.family
			r.cache.Set("ns1.example.com.", dns.TypeAAAA, dns.ClassINET, nil,
				[]dns.RR{aaaaRec("ns1.example.com", "2001:db8::1")}, nil, nil, false, 0)

			res := r.resolveNextNameservers(t.Context(), nsRecords, &dns.Msg{}, "www.example.com.", "com.", 0, false)
			if !slices.Equal(res.addrs, c.want) {
				t.Fatalf("addrs = %v, want %v", res.addrs, c.want)
			}
		})
	}
}

// TestResolveNextNameservers_CoveredGlueProceedsInBackground pins the
// glue-first behaviour: with cache/glue already addressing part of the
// delegation, resolveNextNameservers returns immediately and the uncovered
// NS names resolve in the background — a hanging authority set must never
// hold the walk (the pre-fix code blocked up to DefaultRecursiveQueryTimeout
// through the huaweicloud-dns fleet cycle; observed as the cold-walk tail on
// www.douyin.com, 2026-09).
func TestResolveNextNameservers_CoveredGlueProceedsInBackground(t *testing.T) {
	var calls atomic.Int64
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			calls.Add(1)
			// never answers within any budget
			return nsReplyAfter(10*time.Second, dns.RcodeSuccess)(ctx, msg)
		},
	}}
	r := newTestRecursive()
	r.resolver.queryClient = client
	// A real (empty) cache is required: with cache nil, lookupRootServers
	// bypasses rootCache and returns the real root hints — the fake would
	// reject them instantly instead of hanging.
	r.cache = cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	// The fake is the sole root server — every NS-address walk hangs on it.
	r.rootCache = []string{"10.0.0.1:53"}
	r.rootCacheTime = log.NowUnix()

	nsRecords := []*dns.NS{
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns2.example.com."},
		{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns3.slow-zone.net."},
	}
	resp := &dns.Msg{Extra: []dns.RR{
		aRec("ns1.example.com", "192.0.2.1"),
		aRec("ns2.example.com", "192.0.2.2"),
	}}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	res := r.resolveNextNameservers(ctx, nsRecords, resp, "www.example.com.", "com.", 0, false)
	elapsed := time.Since(start)

	if len(res.addrs) < 2 {
		t.Fatalf("expected the 2 glue addresses, got %v", res.addrs)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("covered delegation blocked %v on the uncovered NS name — glue-first not applied", elapsed)
	}
	// The uncovered name must still resolve in the background.
	deadline := time.Now().Add(500 * time.Millisecond)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("background refinement of the uncovered NS name never fired an upstream query")
	}
}

func TestCollectBestNSMatch_QnameMinimiseContinue(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.SOA{Hdr: dns.Header{Name: "com.", Class: dns.ClassINET}},
		},
	}
	_, _, shouldContinue, termRes := r.collectBestNSMatch(
		resp, ".", "com", "com.", "www.example.com.", true, false, false, nil, nil,
	)
	if !shouldContinue {
		t.Error("should continue when qnameMinimise enabled and no NS match")
	}
	if termRes != nil {
		t.Error("should not return terminal result on continue")
	}
}

// ── checkLameDelegation ─────────────────────────────────────────────────────

func TestCheckLameDelegation_NotLame(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Answer: []dns.RR{
			&dns.A{Hdr: dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET, TTL: 300}, A: rdata.A{}},
		},
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	termRes := r.checkLameDelegation(resp, "com.", "example.com", false, false, nil, &dnssecChain{})
	if termRes != nil {
		t.Error("should return nil when bestMatch differs from currentDomain")
	}
}

func TestCheckLameDelegation_LameDetected(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	termRes := r.checkLameDelegation(resp, "example.com.", "example.com.", false, false, nil, &dnssecChain{})
	if termRes == nil {
		t.Fatal("should detect lame delegation")
	}
	if termRes.Err == nil {
		t.Error("lame delegation should have an error")
	}
}

func TestCheckLameDelegation_AuthoritativeNODATA(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	resp.Authoritative = true
	termRes := r.checkLameDelegation(resp, "example.com.", "example.com.", true, false, nil, &dnssecChain{})
	if termRes == nil {
		t.Fatal("should return terminal result for authoritative self-referral")
	}
	if termRes.Err != nil {
		t.Errorf("authoritative NODATA should not be an error: %v", termRes.Err)
	}
}

// ── responseEchoesQuestion (R3-H1) ────────────────────────────────────────────
// RFC 5452 §9.3: a response that does not echo the query's question must be
// rejected — a replayed signed response for a different name in the same zone
// would otherwise validate and poison the cache.

func TestResponseEchoesQuestion_Match(t *testing.T) {
	resp := &dns.Msg{Question: []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET}}}}
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if !responseEchoesQuestion(resp, q) {
		t.Error("matching question should echo")
	}
}

func TestResponseEchoesQuestion_NameMismatch(t *testing.T) {
	resp := &dns.Msg{Question: []dns.RR{&dns.A{Hdr: dns.Header{Name: "bank.example.com.", Class: dns.ClassINET}}}}
	q := Question{Name: "attacker.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if responseEchoesQuestion(resp, q) {
		t.Error("different-name question must be rejected (cross-name replay)")
	}
}

func TestResponseEchoesQuestion_TypeMismatch(t *testing.T) {
	resp := &dns.Msg{Question: []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.example.com.", Class: dns.ClassINET}}}}
	q := Question{Name: "www.example.com.", Qtype: dns.TypeAAAA, Qclass: dns.ClassINET}
	if responseEchoesQuestion(resp, q) {
		t.Error("different qtype must be rejected")
	}
}

func TestResponseEchoesQuestion_MissingQuestion(t *testing.T) {
	resp := &dns.Msg{} // no question section — some broken servers omit it
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if responseEchoesQuestion(resp, q) {
		t.Error("missing question section must be rejected")
	}
	if responseEchoesQuestion(nil, q) {
		t.Error("nil response must be rejected")
	}
}

func TestResponseEchoesQuestion_CaseInsensitive(t *testing.T) {
	resp := &dns.Msg{Question: []dns.RR{&dns.A{Hdr: dns.Header{Name: "WWW.Example.COM.", Class: dns.ClassINET}}}}
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if !responseEchoesQuestion(resp, q) {
		t.Error("question names must compare case-insensitively (RFC 4343)")
	}
}

// TestCollectBestNSMatch_RootNSAuthorityIsNotAReferral pins the
// wild-observed broken-authority shape: an authoritative answers a
// non-existent name with the ROOT NS set in the authority section (no AA,
// no SOA).  Its owner "." is an ancestor of every queried name, so the
// ancestry check alone accepted it as a referral to the root — the walk
// then aborted as "referred to non-closer zone ." and the name became
// unresolvable.  A referral must delegate at-or-below the zone we asked,
// so the root NS set is not a match and the response falls through to the
// NODATA terminal instead.
func TestCollectBestNSMatch_RootNSAuthorityIsNotAReferral(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: ".", Class: dns.ClassINET, TTL: 518400}, Ns: "a.root-servers.net."},
			&dns.NS{Hdr: dns.Header{Name: ".", Class: dns.ClassINET, TTL: 518400}, Ns: "b.root-servers.net."},
		},
		Rcode: dns.RcodeSuccess,
	}
	best, nsRecords, cont, termRes := r.collectBestNSMatch(
		resp, "cdnudns.com.", "cn.cdnudns.com", "cn.cdnudns.com.", "cn.cdnudns.com.", true, false, false, nil, &dnssecChain{},
	)
	if best == "." || len(nsRecords) > 0 {
		t.Fatalf("root NS set treated as a referral (bestMatch=%q, ns=%d)", best, len(nsRecords))
	}
	if cont || termRes == nil {
		t.Fatal("non-referral NODATA should terminate the walk with a terminal result")
	}
}

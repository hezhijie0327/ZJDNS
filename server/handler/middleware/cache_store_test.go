package middleware

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

func testStore(t *testing.T) cache.Store {
	t.Helper()
	return cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
}

func testQuery(t *testing.T) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	return req
}

func testARecord(ip string) *dns.A {
	return &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

// ── dnssecCacheable unit tests ──────────────────────────────────────────────

func TestDNSSECCacheable(t *testing.T) {
	cases := []struct {
		validated bool
		ede       uint16
		want      bool
		desc      string
	}{
		{true, 0, true, "validated + no EDE"},
		{true, 6, true, "validated + bogus EDE (sticky artifact — always cache)"},
		{true, 7, true, "validated + signature-expired EDE"},
		{true, 8, true, "validated + not-yet-valid EDE"},
		{true, 1, true, "validated + unsupported-algo EDE"},
		{true, 12, true, "validated + NSEC-missing EDE"},
		{true, dns.ExtendedErrorRRSIGsMissing, true, "validated + RRSIGs-missing EDE"},
		{false, 0, true, "unvalidated + no EDE (insecure/unsigned → cache)"},
		{false, dns.ExtendedErrorRRSIGsMissing, false, "unvalidated + RRSIGs-missing → DO NOT cache (signed-zone fail-closed, RFC 4035 §5.2)"},
		{false, 6, false, "unvalidated + DNSBogus → DO NOT cache"},
		{false, 7, false, "unvalidated + signature-expired → DO NOT cache"},
		{false, 8, false, "unvalidated + not-yet-valid → DO NOT cache"},
		{false, 1, false, "unvalidated + unsupported-algo → DO NOT cache"},
		{false, 12, false, "unvalidated + NSEC-missing → DO NOT cache"},
	}
	for _, c := range cases {
		got := resolver.DNSSECCacheable(c.validated, c.ede)
		if got != c.want {
			t.Errorf("%s: resolver.DNSSECCacheable(%v,%d)=%v, want %v", c.desc, c.validated, c.ede, got, c.want)
		}
	}
}

// TestCacheStore_ADSuppressedFreshGate pins the fresh-path AD gate: a
// validated result whose RFC 5155 §9.2 mark is set serves WITHOUT the AD
// bit even to an AD-understanding client — the cache-hit gate
// (BuildPrePackedResponse) carries the same contract.
func TestCacheStore_ADSuppressedFreshGate(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	build := func(qr *resolver.QueryResult) *dns.Msg {
		qctx := initQuestion(&handler.QueryContext{
			Req:              testQuery(t),
			Qname:            "example.com.",
			Qtype:            dns.TypeA,
			StartTime:        time.Now(),
			Protocol:         "udp",
			ResolutionResult: qr,
		})
		qctx.Req.AuthenticatedData = true // AD-understanding client
		return buildFreshResponse(qctx, qr, store, nil, nil)
	}

	control := build(&resolver.QueryResult{
		Answer:    []dns.RR{testARecord("192.0.2.1")},
		Rcode:     dns.RcodeSuccess,
		Cacheable: true,
		Validated: true,
	})
	if !control.AuthenticatedData {
		t.Error("control: a validated clean result must assert AD on the fresh path")
	}

	suppressed := build(&resolver.QueryResult{
		Answer:             []dns.RR{testARecord("192.0.2.1")},
		Rcode:              dns.RcodeSuccess,
		Cacheable:          true,
		Validated:          true,
		DNSSECADSuppressed: true,
	})
	if suppressed.AuthenticatedData {
		t.Error("suppressed result must not assert AD on the fresh path (RFC 5155 §9.2)")
	}
}

// TestCacheStore_BogusEDENotCached verifies that a resolution result with a
// bogus-class DNSSEC EDE is never written to the cache: a dnssec_enforce
// instance sharing the DB would otherwise serve the unauthenticated answer
// from cache, bypassing the enforce gate.
func TestCacheStore_BogusEDENotCached(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			DNSSECEDE: dns.ExtendedErrorDNSBogus, // EDE 6 — bogus
		},
	}))
	// Stats is the single journal recording site — drive buildFreshResponse
	// through it, as the chain would.
	chain := (&Stats{store: store}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, qc *handler.QueryContext) error {
		qc.Res = buildFreshResponse(qc, qc.ResolutionResult, store, nil, nil)
		return nil
	}))
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); found {
		t.Fatal("bogus result must not be cached")
	}
}

// TestCacheStore_RRSIGsMissingNotCached verifies the fail-closed rule: an
// unvalidated result carrying EDE RRSIGs-missing joins the bogus class — a
// zone the chain proves signed must carry signatures on every RRset (RFC
// 4035 §5.2), and caching a signature-stripped answer would hand
// interception a cache lifetime.
func TestCacheStore_RRSIGsMissingNotCached(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			DNSSECEDE: dns.ExtendedErrorRRSIGsMissing, // EDE 10 — fail-closed class
		},
	}))
	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); found {
		t.Fatal("RRSIGs-missing result must not be cached (signed-zone fail-closed)")
	}
}

// TestCacheStore_NoEDECached is the baseline: a clean result (secure or
// insecure, no EDE) is cached.
func TestCacheStore_NoEDECached(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			Validated: true,
		},
	}))
	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("clean result must be cached")
	}
}

// TestCacheStore_ValidatedStickyBogusEDE verifies the fix for the sticky
// chain.lastEDECode bug: a validated response with a bogus EDE (stale from
// an earlier delegation level) must still be cached — the bogus EDE is a
// stale artifact from intermediate DNSSEC failures that has since cleared.
func TestCacheStore_ValidatedStickyBogusEDE(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	// Simulates the sticky-EDE scenario: a previous delegation level set
	// EDE=6, final validation succeeded. After the fix this should never
	// happen in production (validateOrRetry clears lastEDECode on success).
	// Verify that if it DOES happen, the response is cached (Validated
	// takes priority over DNSSECEDE).
	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			Validated: true,
			DNSSECEDE: dns.ExtendedErrorDNSBogus, // EDE 6 — stale from intermediate level
		},
	}))
	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("validated response must be cached even with stale EDE")
	}
}

// TestCacheStore_UnvalidatedNoEDECached verifies that an unvalidated (unsigned
// or insecure delegation) response IS cached — only bogus-class failures are
// excluded.  This is the normal mode for non-DNSSEC domains.
func TestCacheStore_UnvalidatedNoEDECached(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")},
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			Validated: false,
			DNSSECEDE: 0,
		},
	}))
	buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); !found {
		t.Fatal("unvalidated response without EDE must be cached (insecure/unsigned)")
	}
}

// TestCacheStore_UnvalidatedBogusEDENotCached verifies the end-to-end gate:
// all bogus-class EDE codes (6/7/8/1/12) are rejected from the cache when
// the response is NOT validated.
func TestCacheStore_UnvalidatedBogusEDENotCached(t *testing.T) {
	codes := []struct {
		code uint16
		name string
	}{
		{dns.ExtendedErrorDNSBogus, "DNSBogus"},
		{dns.ExtendedErrorSignatureExpired, "SignatureExpired"},
		{dns.ExtendedErrorSignatureNotYetValid, "SignatureNotYetValid"},
		{dns.ExtendedErrorUnsupportedDNSKEYAlgorithm, "UnsupportedAlgo"},
		{dns.ExtendedErrorNSECMissing, "NSECMissing"},
	}
	for _, c := range codes {
		t.Run(c.name, func(t *testing.T) {
			store := testStore(t)
			defer func() { _ = store.Close() }()

			qctx := initQuestion((&handler.QueryContext{
				Req:       testQuery(t),
				Qname:     "example.com.",
				Qtype:     dns.TypeA,
				StartTime: time.Now(),
				Protocol:  "udp",
				ResolutionResult: &resolver.QueryResult{
					Answer:    []dns.RR{testARecord("192.0.2.1")},
					Rcode:     dns.RcodeSuccess,
					Cacheable: true,
					Validated: false,
					DNSSECEDE: c.code,
				},
			}))
			buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

			if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); found {
				t.Fatalf("unvalidated %s must NOT be cached", c.name)
			}
		})
	}
}

// TestCacheStore_TruncatedPassthroughNotCached verifies the forwarding TC
// path: a truncated first-win result is served with the TC bit set (the
// client knows the answer is incomplete and can retry over TCP) and is
// never written to the cache — a TC answer carries partial RRsets.
func TestCacheStore_TruncatedPassthroughNotCached(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion((&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Answer:    []dns.RR{testARecord("192.0.2.1")}, // partial RRset — the rest never made it into the UDP datagram
			Rcode:     dns.RcodeSuccess,
			Cacheable: true,
			Truncated: true,
		},
	}))
	res := buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

	if !res.Truncated {
		t.Fatal("truncated resolution must be served with the TC bit set")
	}
	if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, nil); found {
		t.Fatal("truncated result must not be cached")
	}
}

// TestCacheStore_ECSVerifiedAgainstOutboundPrefix pins RFC 7871 §7.3 (E1):
// the upstream's ECS echo is verified against the ECS actually SENT — the
// §7.1.1-clamped copy on qctx.ECSOutbound — never the client's original
// wider prefix.  A client /32 against an ECS-aware authority (which MUST
// echo the clamped /24) must not be dropped as a mismatch; a genuinely
// mismatched FAMILY still is (RFC 7871 §11.2).
func TestCacheStore_ECSVerifiedAgainstOutboundPrefix(t *testing.T) {
	clientECS := &config.ECSOption{Family: 1, SourcePrefix: 32, Address: net.ParseIP("192.0.2.1").To4()}

	t.Run("clamped echo accepted", func(t *testing.T) {
		store := testStore(t)
		defer func() { _ = store.Close() }()

		qctx := initQuestion((&handler.QueryContext{
			Req:         testQuery(t),
			ECSOpt:      clientECS,
			ECSOutbound: edns.OutboundECS(clientECS), // what the wire carried: /24, 192.0.2.0
			Qname:       "example.com.",
			Qtype:       dns.TypeA,
			StartTime:   time.Now(),
			Protocol:    "udp",
			ResolutionResult: &resolver.QueryResult{
				Answer:    []dns.RR{testARecord("192.0.2.1")},
				Rcode:     dns.RcodeSuccess,
				Cacheable: true,
				// RFC 7871 §7.3: the authority echoes the clamped /24.
				ECS: &config.ECSOption{Family: 1, SourcePrefix: 24, Address: net.ParseIP("192.0.2.0").To4()},
			},
		}))
		res := buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

		if res.Rcode == dns.RcodeServerFailure {
			t.Fatal("a §7.3-compliant clamped /24 echo must not be dropped as a mismatch")
		}
		if qctx.EDE != nil {
			t.Fatalf("EDE set on a matching echo: %v", qctx.EDE)
		}
		if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, clientECS); !found {
			t.Fatal("matching response must be cached")
		}
	})

	t.Run("family mismatch rejected", func(t *testing.T) {
		store := testStore(t)
		defer func() { _ = store.Close() }()

		qctx := initQuestion((&handler.QueryContext{
			Req:         testQuery(t),
			ECSOpt:      clientECS,
			ECSOutbound: edns.OutboundECS(clientECS),
			Qname:       "example.com.",
			Qtype:       dns.TypeA,
			StartTime:   time.Now(),
			Protocol:    "udp",
			ResolutionResult: &resolver.QueryResult{
				Answer:    []dns.RR{testARecord("192.0.2.1")},
				Rcode:     dns.RcodeSuccess,
				Cacheable: true,
				// Spoofed or misrouted: wrong family entirely.
				ECS: &config.ECSOption{Family: 2, SourcePrefix: 56, Address: net.ParseIP("2001:db8::").To16()},
			},
		}))
		res := buildFreshResponse(qctx, qctx.ResolutionResult, store, nil, nil)

		if res.Rcode != dns.RcodeServerFailure {
			t.Fatalf("rcode = %s, want SERVFAIL for an ECS family mismatch", dns.RcodeToString[res.Rcode])
		}
		if _, found, _ := store.Get("example.com.", dns.TypeA, dns.ClassINET, clientECS); found {
			t.Fatal("mismatched response must not be cached (RFC 7871 §11.2)")
		}
	})
}

// TestCacheStore_MissRecordsRealRcode verifies the miss path records the real
// resolution rcode into the in-memory stats journal: an NXDOMAIN must land in
// the nxdomain group, not noerror (the pre-fix behaviour hardcoded
// RcodeSuccess, hiding SERVFAIL/NXDOMAIN domains from the debug journal).
func TestCacheStore_MissRecordsRealRcode(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qctx := initQuestion(&handler.QueryContext{
		Req:       testQuery(t),
		Qname:     "example.com.",
		Qtype:     dns.TypeA,
		StartTime: time.Now(),
		Protocol:  "udp",
		ResolutionResult: &resolver.QueryResult{
			Rcode:     dns.RcodeNameError, // NXDOMAIN
			Cacheable: true,
		},
	})
	// Stats is the single journal recording site — drive buildFreshResponse
	// through it, as the chain would.
	chain := (&Stats{store: store}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, qc *handler.QueryContext) error {
		qc.Res = buildFreshResponse(qc, qc.ResolutionResult, store, nil, nil)
		return nil
	}))
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	lines := store.StatsRcode()
	var journalLine string
	for _, line := range lines {
		if strings.HasPrefix(line, "nxdomain:") {
			journalLine = line
			break
		}
	}
	if journalLine == "" {
		t.Fatalf("no nxdomain journal line in StatsRcode(): %v", lines)
	}
	if !strings.Contains(journalLine, "example.com.=1") {
		t.Errorf("nxdomain line = %q, want it to contain example.com.=1", journalLine)
	}
}

// TestBuildError_EDETextCarriesUpstreamHint pins the diagnostic contract:
// a forward validation failure carrying EDE 10 surfaces the actionable
// "upstream strips RRSIGs" text on the response EDE, so an operator sees
// the cause without reading debug logs.
func TestBuildError_EDETextCarriesUpstreamHint(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	const hint = "upstream returned no RRSIGs — it likely strips DNSSEC records; use a DNSSEC-preserving upstream (RFC 4035 §3.2.2)"
	qctx := initQuestion(&handler.QueryContext{
		Req:    testQuery(t),
		Qname:  "example.com.",
		Qtype:  dns.TypeA,
		Qclass: dns.ClassINET,
		ResolutionResult: &resolver.QueryResult{
			DNSSECEDE:     dns.ExtendedErrorRRSIGsMissing,
			DNSSECEDEText: hint,
			Err:           errors.New("dnssec: no RRSIG"),
		},
	})
	m := &CacheStore{store: store}
	_ = m.buildError(qctx)
	if qctx.EDE == nil {
		t.Fatal("buildError attached no EDE")
	}
	if qctx.EDE.InfoCode != dns.ExtendedErrorRRSIGsMissing {
		t.Fatalf("EDE code = %d, want RRSIGsMissing", qctx.EDE.InfoCode)
	}
	if qctx.EDE.ExtraText != hint {
		t.Fatalf("EDE text = %q, want the upstream hint", qctx.EDE.ExtraText)
	}
}

// TestFreshResponse_CompactRestoredNonCO pins RFC 9824 §5.1 on the miss
// path: a compact-restored NXDOMAIN may be shown as NXDOMAIN only to
// clients that signaled the Compact Answers OK bit — everyone else gets
// the rcode reset to NOERROR (the NSEC/NXNAME proof stays in the answer).
func TestFreshResponse_CompactRestoredNonCO(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	qr := &resolver.QueryResult{
		Authority:       []dns.RR{&dns.NSEC{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}}},
		Rcode:           dns.RcodeNameError,
		CompactRestored: true,
		Cacheable:       true,
	}

	// DO=1 clients: the RFC 4035 §3.2.1 serve filter keeps DNSSEC proofs,
	// so the NXNAME NSEC stays visible in both responses.
	build := func(co bool) *dns.Msg {
		qctx := initQuestion(&handler.QueryContext{
			Req:                   testQuery(t),
			Qname:                 "example.com.",
			Qtype:                 dns.TypeA,
			Protocol:              "udp",
			ClientRequestedDNSSEC: true,
			ResolutionResult:      qr,
		})
		qctx.Req.CompactAnswers = co
		return buildFreshResponse(qctx, qr, store, nil, nil)
	}

	nonCO := build(false)
	if nonCO.Rcode != dns.RcodeSuccess {
		t.Errorf("non-CO client rcode = %s, want NOERROR (RFC 9824 §5.1 rcode reset)", dns.RcodeToString[nonCO.Rcode])
	}
	if len(nonCO.Ns) == 0 {
		t.Error("non-CO client must still receive the NXNAME NSEC proof in the authority section")
	}

	co := build(true)
	if co.Rcode != dns.RcodeNameError {
		t.Errorf("CO client rcode = %s, want NXDOMAIN (compact answer shown as-is)", dns.RcodeToString[co.Rcode])
	}
}

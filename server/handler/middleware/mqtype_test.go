package middleware

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// fakeMQResolver implements handler.Resolver for MQTYPE tests.
type fakeMQResolver struct {
	servers          int
	recursiveServers int // pseudo-servers with protocol=recursive
	results          map[uint16]*resolver.QueryResult
}

// blockingMQResolver stalls every query — used to prove call paths that
// must NOT consult the resolver.
type blockingMQResolver struct{}

// slowMQResolver answers after a fixed delay.
type slowMQResolver struct {
	delay time.Duration
}

// countingMQResolver records every query — used to prove a path that must
// not consult the resolver.
type countingMQResolver struct{ entered atomic.Int32 }

var errTestNotFound = mqtypeError("not found")

func (c *countingMQResolver) Query(_ context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	c.entered.Add(1)
	return &resolver.QueryResult{Err: errTestNotFound}
}

func (c *countingMQResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (c *countingMQResolver) IsTrustedRootKeyTag(uint16) bool { return false }

func (b *blockingMQResolver) Query(ctx context.Context, _ handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	<-ctx.Done()
	return &resolver.QueryResult{Err: ctx.Err()}
}

func (b *blockingMQResolver) UpstreamServers() []*config.UpstreamServer {
	return []*config.UpstreamServer{{Protocol: config.ProtoRecursive}}
}

func (b *blockingMQResolver) IsTrustedRootKeyTag(uint16) bool { return false }

func (s *slowMQResolver) Query(ctx context.Context, q handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	select {
	case <-time.After(s.delay):
		return &resolver.QueryResult{Answer: []dns.RR{aaaaRecord("2001:db8::9")}, Rcode: 0, Cacheable: true}
	case <-ctx.Done():
		return &resolver.QueryResult{Err: ctx.Err()}
	}
}

func (s *slowMQResolver) UpstreamServers() []*config.UpstreamServer {
	return []*config.UpstreamServer{{Protocol: config.ProtoRecursive}}
}

func (s *slowMQResolver) IsTrustedRootKeyTag(uint16) bool { return false }

func (f *fakeMQResolver) Query(_ context.Context, q handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	if r, ok := f.results[q.Qtype]; ok {
		return r
	}
	return &resolver.QueryResult{Err: errTestNotFound}
}

func (f *fakeMQResolver) UpstreamServers() []*config.UpstreamServer {
	out := make([]*config.UpstreamServer, 0, f.servers+f.recursiveServers)
	for range f.recursiveServers {
		out = append(out, &config.UpstreamServer{Protocol: config.ProtoRecursive})
	}
	for range f.servers {
		out = append(out, &config.UpstreamServer{})
	}
	return out
}

func (f *fakeMQResolver) IsTrustedRootKeyTag(uint16) bool { return false }

func mqTestStore(t *testing.T) cache.Store {
	t.Helper()
	return cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
}

func mqQuery(t *testing.T, types ...uint16) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	req.Pseudo = append(req.Pseudo, &dns.MQQUERY{Types: types})
	return req
}

func aRecord(ip string) *dns.A {
	return &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

// TestMQTYPE_NoOption_Delegates verifies queries without MQTYPE-Query pass
// through untouched.
func TestMQTYPE_NoOption_Delegates(t *testing.T) {
	nextCalled := false
	chain := (&MQType{}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	if err := chain.ServeDNS(context.Background(), initQuestion(&handler.QueryContext{Req: req})); err != nil {
		t.Fatal(err)
	}
	if !nextCalled {
		t.Error("queries without MQTYPE-Query must delegate")
	}
}

// TestMQTYPE_InvalidOptions_FORMERR verifies RFC 10029 §3.3 FORMERR conditions.
func TestMQTYPE_InvalidOptions_FORMERR(t *testing.T) {
	cases := []struct {
		name  string
		types []uint16
	}{
		{"empty list", nil},
		{"meta type", []uint16{dns.TypeANY}},
		{"duplicate", []uint16{dns.TypeAAAA, dns.TypeAAAA}},
		{"duplicates primary", []uint16{dns.TypeA}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := (&MQType{}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
				t.Error("next must not run for invalid MQTYPE-Query")
				return nil
			}))
			qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, tc.types...)})
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
				t.Errorf("rcode = %v, want FORMERR", qctx.Res)
			}
		})
	}
}

// TestMQTYPE_DuplicateOption_FORMERR verifies §3.3: a second MQTYPE-Query
// option is rejected with FORMERR (and must not panic).
func TestMQTYPE_DuplicateOption_FORMERR(t *testing.T) {
	chain := (&MQType{}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		t.Error("next must not run for duplicate MQTYPE-Query")
		return nil
	}))
	req := mqQuery(t, dns.TypeAAAA)
	req.Pseudo = append(req.Pseudo, &dns.MQQUERY{Types: []uint16{dns.TypeTXT}})
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %v, want FORMERR", qctx.Res)
	}
}

// TestMQTYPE_InboundResponse_FORMERR verifies §3.3: an MQTYPE-Response in an
// inbound message is rejected with FORMERR.
func TestMQTYPE_InboundResponse_FORMERR(t *testing.T) {
	chain := (&MQType{}).Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		t.Error("next must not run for inbound MQTYPE-Response")
		return nil
	}))
	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	req.Pseudo = append(req.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}})
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %v, want FORMERR", qctx.Res)
	}
}

// TestMQTYPE_Merge_CacheHit verifies recursive-mode merging: the additional
// type is resolved from the cache, merged into the primary response, and the
// MQTYPE-Response option lists the completed type.
func TestMQTYPE_Merge_CacheHit(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	// Cache an AAAA entry for the additional type.
	store.Set("example.com.", dns.TypeAAAA, dns.ClassINET, nil,
		[]dns.RR{&dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("2001:db8::1")}},
		nil, nil, false, 0)

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		// Primary response: A record.
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if len(qctx.Res.Answer) != 2 {
		t.Fatalf("answer count = %d, want 2 (A + AAAA)", len(qctx.Res.Answer))
	}
	var foundMQ bool
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok {
			foundMQ = true
			if len(mqr.Types) != 1 || mqr.Types[0] != dns.TypeAAAA {
				t.Errorf("MQRESPONSE types = %v, want [AAAA]", mqr.Types)
			}
		}
	}
	if !foundMQ {
		t.Error("MQTYPE-Response option missing from merged response")
	}
}

// TestMQTYPE_Merge_SkipMismatch verifies §3.4: a QTx with mismatching RCODE
// is not merged and not listed.
func TestMQTYPE_Merge_SkipMismatch(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeAAAA: {Rcode: dns.RcodeNameError, Cacheable: true}, // NXDOMAIN ≠ primary NOERROR
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if len(qctx.Res.Answer) != 1 {
		t.Errorf("answer count = %d, want 1 (mismatched type must not merge)", len(qctx.Res.Answer))
	}
	// §3.4: the option must still be present, with an empty list.
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok && len(mqr.Types) != 0 {
			t.Errorf("MQRESPONSE types = %v, want empty", mqr.Types)
		}
	}
}

// TestMQTYPE_Merge_SkipADSuppressedQTx pins the §3.4 flags-mismatch class
// for the AD vertical: a validated-but-AD-suppressed QTx (RFC 5155 §9.2)
// must not merge under an AD=1 primary — the merged records would ride the
// primary's AD assertion.
func TestMQTYPE_Merge_SkipADSuppressedQTx(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Rcode: 0, Cacheable: true, Validated: true, DNSSECADSuppressed: true},
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		qctx.Res.AuthenticatedData = true // AD=1 primary
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if len(qctx.Res.Answer) != 1 {
		t.Errorf("answer count = %d, want 1 — a suppressed QTx must not merge under an AD=1 primary", len(qctx.Res.Answer))
	}
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok && len(mqr.Types) != 0 {
			t.Errorf("MQRESPONSE types = %v, want empty", mqr.Types)
		}
	}
}

// TestMQTYPE_Merge_TruncatedPrimary verifies RFC 10029 §3.4: a truncated
// (TC=1) primary response MUST NOT be extended — no additional types are
// resolved, and the MQTYPE-Response option is still returned (empty list).
func TestMQTYPE_Merge_TruncatedPrimary(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	// A resolvable AAAA — if the additional type were processed, it would
	// merge (RCODE/AA/AD all match); its absence proves the early exit.
	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Rcode: 0, Cacheable: true},
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		qctx.Res.Truncated = true // TC=1 primary
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if got := len(qctx.Res.Answer); got != 1 {
		t.Errorf("answer count = %d, want 1 (additional types must not be processed for a truncated primary)", got)
	}
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok && len(mqr.Types) != 0 {
			t.Errorf("MQRESPONSE types = %v, want empty for truncated primary", mqr.Types)
		}
	}
}

// TestMQTYPE_Merge_BudgetClientUDPSize verifies the merge budget is clamped
// to the client's advertised UDP size (RFC 2181 §9) — a large additional
// RRset that fits below the server cap but not the client's limit must be
// skipped, so the merged response never triggers a post-merge truncation.
func TestMQTYPE_Merge_BudgetClientUDPSize(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	bigTXT := &dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{strings.Repeat("x", 500)}}
	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeTXT: {Answer: []dns.RR{bigTXT}, Rcode: 0, Cacheable: true},
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	cases := []struct {
		name       string
		udpSize    uint16
		wantMerged bool
	}{
		{"client advertises 512", dns.MinMsgSize, false}, // budget ≈ 512−44−64 = 404 < ~526-byte TXT
		{"client advertises 1232", 1232, true},           // budget ≈ 1124 ≥ TXT
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := mqQuery(t, dns.TypeTXT)
			req.UDPSize = tc.udpSize
			qctx := initQuestion(&handler.QueryContext{Req: req})
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			got := len(qctx.Res.Answer)
			want := 1
			if tc.wantMerged {
				want = 2
			}
			if got != want {
				t.Errorf("answer count = %d, want %d (TXT %s merged)", got, want, map[bool]string{true: "must be", false: "must not be"}[tc.wantMerged])
			}
		})
	}
}

// TestMQTYPE_Merge_AAFlagMismatch verifies RFC 10029 §3.4: an additional
// response whose AA flag differs from the primary (the RFC's own NS/DS
// zone-cut example) MUST NOT be merged.
func TestMQTYPE_Merge_AAFlagMismatch(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	for _, tc := range []struct {
		name   string
		addAA  bool
		merged bool
	}{
		{"primary AA=1, additional AA=0 — skipped", false, false},
		{"primary AA=1, additional AA=1 — merged", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
				dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Rcode: 0, Cacheable: true, Authoritative: tc.addAA},
			}}
			m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
			chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
				qctx.Res = handler.BuildResponseMsg(qctx.Req)
				qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
				qctx.Res.Authoritative = true // e.g. zone-rule primary (RFC 9606)
				return nil
			}))

			qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.merged {
				want = 2
			}
			if got := len(qctx.Res.Answer); got != want {
				t.Errorf("answer count = %d, want %d", got, want)
			}
		})
	}
}

// TestMQTYPE_Merge_FiltersDNSSECForDO0 verifies RFC 3225 §4.4: a DO=0
// client must not receive DNSSEC proofs in the merged additional RRsets
// (the cache stores raw DO=1 records; standalone queries filter at serve
// time — the merge must filter too).
func TestMQTYPE_Merge_FiltersDNSSECForDO0(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeAAAA, Algorithm: 13, Labels: 2, OrigTTL: 300, Expiration: 4102444800, Inception: 4102444800, KeyTag: 12345, SignerName: "example.com.", Signature: "c2lnbmF0dXJl",
	}
	entry := []dns.RR{aaaaRecord("2001:db8::1"), rrsig}
	// The cache key never splits on the DO bit (see buildCacheKey) — one
	// Set serves both DO subtests below.
	store.Set("example.com.", dns.TypeAAAA, dns.ClassINET, nil, entry, nil, nil, false, 0)

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	for _, tc := range []struct {
		name        string
		do          bool
		wantDNSSEC  bool
		wantAnswers int
	}{
		{"DO=0 — proofs filtered", false, false, 2},
		{"DO=1 — proofs kept", true, true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA), ClientRequestedDNSSEC: tc.do})
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			if got := len(qctx.Res.Answer); got != tc.wantAnswers {
				t.Errorf("answer count = %d, want %d (A + AAAA %s RRSIG)", got, tc.wantAnswers, map[bool]string{true: "+", false: "−"}[tc.wantDNSSEC])
			}
			foundRRSIG := false
			for _, rr := range qctx.Res.Answer {
				if _, isRRSIG := rr.(*dns.RRSIG); isRRSIG {
					foundRRSIG = true
					break
				}
			}
			if foundRRSIG != tc.wantDNSSEC {
				t.Errorf("RRSIG present in merged answer = %t, want %t", foundRRSIG, tc.wantDNSSEC)
			}
		})
	}
}

// TestMQTYPE_Merge_MaxQTx verifies the fixed §4 QTx cap: only the first
// DefaultMQTypeMaxQTx additional types are processed; the rest are absent
// from the MQTYPE-Response list.
func TestMQTYPE_Merge_MaxQTx(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	if config.DefaultMQTypeMaxQTx >= 5 {
		t.Fatalf("test needs DefaultMQTypeMaxQTx < 5, got %d", config.DefaultMQTypeMaxQTx)
	}
	types := []uint16{dns.TypeAAAA, dns.TypeTXT, dns.TypeCNAME, dns.TypeMX, dns.TypePTR}
	results := make(map[uint16]*resolver.QueryResult, len(types))
	for i, qt := range types {
		rr := dns.RR(&dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{fmt.Sprintf("type-%d", i)}})
		switch qt {
		case dns.TypeAAAA:
			rr = aaaaRecord("2001:db8::1")
		case dns.TypeCNAME:
			rr = &dns.CNAME{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Target: "target.example.com."}
		case dns.TypeMX:
			rr = &dns.MX{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Preference: 10, Mx: "mx.example.com."}
		case dns.TypePTR:
			rr = &dns.PTR{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Ptr: "target.example.com."}
		}
		results[qt] = &resolver.QueryResult{Answer: []dns.RR{rr}, Rcode: 0, Cacheable: true}
	}
	fake := &fakeMQResolver{results: results}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, types...)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if got := len(qctx.Res.Answer); got != 1+config.DefaultMQTypeMaxQTx {
		t.Errorf("answer count = %d, want %d (primary + first %d types)", got, 1+config.DefaultMQTypeMaxQTx, config.DefaultMQTypeMaxQTx)
	}
	var listed []uint16
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok {
			listed = mqr.Types
		}
	}
	if len(listed) != config.DefaultMQTypeMaxQTx {
		t.Fatalf("MQRESPONSE lists %d types, want %d: %v", len(listed), config.DefaultMQTypeMaxQTx, listed)
	}
	for i, qt := range listed {
		if qt != types[i] {
			t.Errorf("MQRESPONSE[%d] = %s, want %s (first N types in order)", i, dns.TypeToString[qt], dns.TypeToString[types[i]])
		}
	}
}

// ── Chain-integration tests (H1 / H2 / H4) ───────────────────────────────────
// These exercise the REAL AssembleChain order, where MQTYPE runs inside EDNS
// and outside CacheStore:
//
//	Response → EDNS → MQTYPE → CacheStore → ... → Resolution
//
// H1: miss path — CacheStore.post builds qctx.Res before MQTYPE.post merges.
// H2: hit path — a pre-packed cache response is unpacked inside merge so the
//     merged RRs survive the outer Response middleware.
// H4: plain UDP/TCP — the request arrives with Pseudo empty (miekg
//     MsgOptionUnpackQuestion); EDNS.pre unpacks it before MQTYPE.pre.

func aaaaRecord(ip string) *dns.AAAA {
	return &dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

// chainTestDeps builds the AssembleChain dependencies with a real cache store
// and EDNS handler.
func chainTestDeps(store cache.Store, res handler.Resolver) *Dependencies {
	ednsHandler, _ := edns.NewHandler(config.ECSConfig{})
	return &Dependencies{
		Config:   &config.ServerConfig{Server: config.ServerSettings{Features: config.FeatureFlags{}}},
		Cache:    store,
		EDNS:     ednsHandler,
		Resolver: res,
	}
}

// TestMQTYPE_Chain_MissPath (H1): recursive-mode cache miss — the primary
// response is built by CacheStore from ResolutionResult AFTER MQTYPE.post
// previously ran, so the merge never executed.  With the chain reorder the
// merged AAAA and MQTYPE-Response must appear.
func TestMQTYPE_Chain_MissPath(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeA:    {Answer: []dns.RR{aRecord("192.0.2.1")}, Cacheable: true},
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Cacheable: true},
	}}
	chain := AssembleChain(chainTestDeps(store, fake))

	req := mqQuery(t, dns.TypeAAAA)
	qctx := initQuestion(&handler.QueryContext{Req: req, Qname: "example.com.", Qtype: dns.TypeA})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response produced")
	}
	var foundAAAA, foundMQ bool
	for _, rr := range qctx.Res.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			foundAAAA = true
		}
	}
	for _, rr := range qctx.Res.Pseudo {
		if _, ok := rr.(*dns.MQRESPONSE); ok {
			foundMQ = true
		}
	}
	if !foundAAAA {
		t.Error("miss path: AAAA not merged into the response (H1)")
	}
	if !foundMQ {
		t.Error("miss path: MQTYPE-Response option missing (H1)")
	}
}

// TestMQTYPE_Chain_HitPath (H2): recursive-mode cache hit — CacheLookup sets
// a pre-packed primary (Data set, sections nil); merge must unpack it so the
// merged AAAA and MQTYPE-Response survive the outer Response middleware
// (which would otherwise rebuild the sections from the wire and lose them).
func TestMQTYPE_Chain_HitPath(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	// Pre-warm the primary (A) and the additional (AAAA).
	store.Set("example.com.", dns.TypeA, dns.ClassINET, nil,
		[]dns.RR{aRecord("192.0.2.1")}, nil, nil, false, 0)
	store.Set("example.com.", dns.TypeAAAA, dns.ClassINET, nil,
		[]dns.RR{aaaaRecord("2001:db8::1")}, nil, nil, false, 0)

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{}}
	chain := AssembleChain(chainTestDeps(store, fake))

	req := mqQuery(t, dns.TypeAAAA)
	qctx := initQuestion(&handler.QueryContext{Req: req, Qname: "example.com.", Qtype: dns.TypeA})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response produced")
	}
	var foundAAAA, foundMQ bool
	for _, rr := range qctx.Res.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			foundAAAA = true
		}
	}
	for _, rr := range qctx.Res.Pseudo {
		if _, ok := rr.(*dns.MQRESPONSE); ok {
			foundMQ = true
		}
	}
	if !foundAAAA {
		t.Error("hit path: AAAA not merged into the response (H2)")
	}
	if !foundMQ {
		t.Error("hit path: MQTYPE-Response option missing (H2)")
	}
}

// TestMQTYPE_Chain_PlainTransportPseudoEmpty (H4): plain UDP/TCP listeners
// deliver question-only messages (Pseudo nil, Options=MsgOptionUnpackQuestion
// semantics).  EDNS.pre must populate Pseudo before MQTYPE.pre's findMQQUERY,
// so the merge runs — previously the MQTYPE-Query option was invisible on
// plain transports.
func TestMQTYPE_Chain_PlainTransportPseudoEmpty(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeA:    {Answer: []dns.RR{aRecord("192.0.2.1")}, Cacheable: true},
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Cacheable: true},
	}}
	chain := AssembleChain(chainTestDeps(store, fake))

	// Build the request exactly as a miekg dns.Server delivers it: wire in
	// Data, only the question unpacked, Pseudo nil.
	req := mqQuery(t, dns.TypeAAAA)
	req.Options = dns.MsgOptionUnpackQuestion
	if err := req.Pack(); err != nil {
		t.Fatalf("pack request: %v", err)
	}
	wire := req.Data
	req2 := new(dns.Msg)
	req2.Data = wire
	req2.Options = dns.MsgOptionUnpackQuestion
	if err := req2.Unpack(); err != nil {
		// Simulate the listener's question-only unpack.
		t.Fatalf("unpack request: %v", err)
	}
	if len(req2.Pseudo) != 0 {
		t.Fatal("test setup: expected Pseudo empty after question-only unpack")
	}

	if err := handler.EnsureFullUnpack(req2); err != nil { // pipeline-entry parse (ServeDNS owns it now)
		t.Fatalf("entry unpack: %v", err)
	}
	qctx := initQuestion(&handler.QueryContext{Req: req2, Qname: "example.com.", Qtype: dns.TypeA})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response produced")
	}
	var foundAAAA, foundMQ bool
	for _, rr := range qctx.Res.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			foundAAAA = true
		}
	}
	for _, rr := range qctx.Res.Pseudo {
		if _, ok := rr.(*dns.MQRESPONSE); ok {
			foundMQ = true
		}
	}
	if !foundAAAA {
		t.Error("plain transport: AAAA not merged (H4 — MQTYPE-Query invisible)")
	}
	if !foundMQ {
		t.Error("plain transport: MQTYPE-Response option missing (H4)")
	}
}

// TestMQTYPE_ForwardingMode_MergesLocally verifies forwarding mode merges
// locally too — ZJDNS is a full resolver, so the response supports MQTYPE
// even when no hop in the upstream chain does.  The option is never passed
// through.
func TestMQTYPE_ForwardingMode_MergesLocally(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{
		servers: 1, // upstream configured → forwarding mode
		results: map[uint16]*resolver.QueryResult{
			dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Cacheable: true},
		},
	}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Answer) != 2 {
		t.Errorf("answer count = %d, want 2 (A + AAAA — forwarding must merge locally)", len(qctx.Res.Answer))
	}
	var mqFound bool
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok {
			mqFound = true
			if len(mqr.Types) != 1 || mqr.Types[0] != dns.TypeAAAA {
				t.Errorf("MQRESPONSE types = %v, want [AAAA]", mqr.Types)
			}
		}
	}
	if !mqFound {
		t.Error("forwarding mode must return MQTYPE-Response (local merge)")
	}
}

// TestMergeRRs_Deduplicates verifies RFC 10029 §3.4 RR deduplication.
func TestMergeRRs_Deduplicates(t *testing.T) {
	a := aRecord("192.0.2.1")
	b := aRecord("192.0.2.2")
	merged := mergeRRs([]dns.RR{a, b}, []dns.RR{a, b, aRecord("192.0.2.3")})
	if len(merged) != 3 {
		t.Errorf("merged length = %d, want 3 (duplicates removed)", len(merged))
	}
}

// TestMergeRRs_CaseInsensitiveDedup verifies that a CNAME merged from the A
// chain and the AAAA chain collapses to one record even when the targets
// differ in case (each authority echoes the case of its own query) and TTL
// (RFC 4343 §3; regression: duplicate CNAMEs in merged responses).
func TestMergeRRs_CaseInsensitiveDedup(t *testing.T) {
	a := &dns.CNAME{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Target: "www.example.net."}
	b := &dns.CNAME{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 257}, Target: "WWW.ExAmPle.NET."}
	merged := mergeRRs([]dns.RR{a}, []dns.RR{b})
	if len(merged) != 1 {
		t.Fatalf("merged length = %d, want 1 (case/TTL variants are the same record)", len(merged))
	}
}

// TestMergeRRs_DataBytesStayExact verifies that dedup keeps data bytes exact:
// two TXT records with different content are distinct even when one is a
// case variant of the other.
func TestMergeRRs_DataBytesStayExact(t *testing.T) {
	a := &dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{"v=spf1 include:Foo"}}
	b := &dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{"v=spf1 include:foo"}}
	merged := mergeRRs([]dns.RR{a}, []dns.RR{b})
	if len(merged) != 2 {
		t.Fatalf("merged length = %d, want 2 (TXT content is case-sensitive data)", len(merged))
	}
}

// ── entryRcode (M6) ───────────────────────────────────────────────────────────

// TestEntryRcode_ExtendedRcode verifies that rcodes >= 16 are read from the
// OPT record's TTL high byte (RFC 6891 §6.1.3) — previously only the low
// nibble was read, misclassifying e.g. BADVERS as NOERROR and breaking the
// RFC 10029 §3.4 RCODE-match check.

// TestMQTYPE_Chain_MissPath_RecursivePseudoServer: the recursive-only
// config puts a protocol=recursive pseudo-server in the upstream list —
// the forwarding gate must not treat it as a real upstream, or the merge
// is silently skipped in recursive mode (live-test catch, debug.md).
func TestMQTYPE_Chain_MissPath_RecursivePseudoServer(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{
		recursiveServers: 1, // {protocol: recursive} pseudo-server
		results: map[uint16]*resolver.QueryResult{
			dns.TypeA:    {Answer: []dns.RR{aRecord("192.0.2.1")}, Cacheable: true},
			dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::1")}, Cacheable: true},
		},
	}
	chain := AssembleChain(chainTestDeps(store, fake))

	req := mqQuery(t, dns.TypeAAAA)
	qctx := initQuestion(&handler.QueryContext{Req: req, Qname: "example.com.", Qtype: dns.TypeA})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response produced")
	}
	var foundAAAA, foundMQ bool
	for _, rr := range qctx.Res.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			foundAAAA = true
		}
	}
	for _, rr := range qctx.Res.Pseudo {
		if _, ok := rr.(*dns.MQRESPONSE); ok {
			foundMQ = true
		}
	}
	if !foundAAAA {
		t.Error("recursive pseudo-server in list must not suppress the merge (AAAA missing)")
	}
	if !foundMQ {
		t.Error("recursive pseudo-server in list must not suppress the merge (MQRESPONSE missing)")
	}
}

// TestMQTYPE_Merge_SkipNoCacheEDE verifies the merge gate for the ZJDNS
// fallback mark: a QTx result carrying EDE 65280 must not merge its records
// into the client response — the per-query mark is the only thing bounding
// that data's blast radius, and a merge would strip it.
func TestMQTYPE_Merge_SkipNoCacheEDE(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::bad")}, Rcode: 0, Cacheable: false, UpstreamEDE: &dns.EDE{InfoCode: edns.EDEZJDNSFallback}},
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}

	if got := len(qctx.Res.Answer); got != 1 {
		t.Errorf("answer count = %d, want 1 (no-cache-marked QTx must not merge)", got)
	}
	for _, rr := range qctx.Res.Answer {
		if a, ok := rr.(*dns.AAAA); ok && a.Addr.String() == "2001:db8::bad" {
			t.Error("fallback-marked AAAA leaked into the merged response")
		}
	}
	// §3.4: the option stays present with an empty completed list.
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok && len(mqr.Types) != 0 {
			t.Errorf("MQRESPONSE types = %v, want empty", mqr.Types)
		}
	}
}

// TestMergeRRs_SrcSelfDedupAcrossAppends pins the dstKeys lockstep: dst
// grows while src records are appended, and a later src record duplicating
// an earlier append must still dedup (the precomputed dst slice alone would
// index out of range on the grown dst).
func TestMergeRRs_SrcSelfDedupAcrossAppends(t *testing.T) {
	dst := []dns.RR{aRecord("192.0.2.1")}
	src := []dns.RR{
		aaaaRecord("2001:db8::1"),
		aaaaRecord("2001:db8::1"), // dup of the append above
		aaaaRecord("2001:db8::2"),
	}
	out := mergeRRs(dst, src)
	if len(out) != 3 {
		t.Fatalf("merged len = %d, want 3 (src self-duplicate dropped): %+v", len(out), out)
	}
}

// TestMQTYPE_LocalRejectionSkipsMerge pins the merge-entry short-circuit: a
// locally-rejected primary (REFUSED/FORMERR — ACL, validation, zone policy)
// must return immediately instead of waiting out the QTx resolve budget —
// the merge's RCODE gate would drop every additional result anyway.
func TestMQTYPE_LocalRejectionSkipsMerge(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	// The QTx resolver blocks past the test budget when consulted to the
	// bitter end — the short-circuit must keep the handler off that path.
	blocking := &blockingMQResolver{}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, blocking, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Rcode = dns.RcodeRefused // the shape ACL/zone policy produces
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- chain.ServeDNS(context.Background(), qctx) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("rejection took %v — the merge waited for the QTx budget", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("locally-rejected MQTYPE query never returned — merge is blocked on QTx results")
	}
	if qctx.Res.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode = %d, want REFUSED unchanged", qctx.Res.Rcode)
	}
	// RFC 10029 §3.4: the MQTYPE-Response option MUST be returned even for
	// a failed primary — empty list (no type completes against REFUSED).
	found := false
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok {
			found = true
			if len(mqr.Types) != 0 {
				t.Errorf("MQRESPONSE types = %v, want empty for a failed primary", mqr.Types)
			}
		}
	}
	if !found {
		t.Error("rejection response must carry an MQTYPE-Response option (RFC 10029 §3.4 MUST)")
	}
}

// TestMQTYPE_TCPrimaryDrainWarmsCache pins the detached TC drain (Round C
// RC-4): QTx results that land after the truncated primary returns are
// still written to the cache, so the client's TCP retry finds them warm.
func TestMQTYPE_TCPrimaryDrainWarmsCache(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	// The QTx resolver is slow — slower than the primary's immediate
	// truncated response — proving the drain waits instead of only
	// consuming what already finished.
	slow := &slowMQResolver{delay: 150 * time.Millisecond}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, slow, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Answer = []dns.RR{aRecord("192.0.2.1")}
		qctx.Res.Truncated = true
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	// The response must not wait for the slow QTx.
	if qctx.Res == nil || !qctx.Res.Truncated {
		t.Fatal("truncated primary must be returned as-is")
	}

	// The drain writes the late QTx result — poll briefly for it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok, _ := store.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil); ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("late QTx result was never cached — the TC drain must consume it after the primary returns")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestMQTYPE_FailedPrimary_CarriesMQRESPONSE pins RFC 10029 §3.4: a
// conforming server MUST return an MQTYPE-Response option in its response
// even when the primary itself failed (SERVFAIL, REFUSED, ...) — the empty
// list signals support and reports no completed types.
func TestMQTYPE_FailedPrimary_CarriesMQRESPONSE(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	fake := &fakeMQResolver{results: map[uint16]*resolver.QueryResult{
		dns.TypeAAAA: {Answer: []dns.RR{aaaaRecord("2001:db8::9")}, Rcode: 0, Cacheable: true},
	}}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, fake, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Rcode = dns.RcodeServerFailure // failed primary
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rr := range qctx.Res.Pseudo {
		if mqr, ok := rr.(*dns.MQRESPONSE); ok {
			found = true
			if len(mqr.Types) != 0 {
				t.Errorf("MQRESPONSE types = %v, want empty (no type completes against a SERVFAIL primary)", mqr.Types)
			}
		}
	}
	if !found {
		t.Error("failed primary carries no MQTYPE-Response option — RFC 10029 §3.4 MUST")
	}
}

// TestMQTYPE_NonINClass_NoFanOut: the QTx lookups reach the resolver
// directly, ahead of the terminal's class gate.  A CHAOS query is served by
// zone rules alone — its option must not fan out to upstreams from here.
func TestMQTYPE_NonINClass_NoFanOut(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	counting := &countingMQResolver{}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, counting, nil)}
	nextCalled := false
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Rcode = dns.RcodeRefused // what the terminal does for CHAOS
		return nil
	}))

	req := mqQuery(t, dns.TypeAAAA)
	req.Question[0].Header().Class = dns.ClassCHAOS
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if !nextCalled {
		t.Fatal("the query must still travel to the terminal")
	}
	// A spawned QTx runs on its own goroutine: let one show up before judging.
	time.Sleep(50 * time.Millisecond)
	if n := counting.entered.Load(); n != 0 {
		t.Fatalf("resolver entered %d time(s) for a CHAOS query — the QTx fan-out bypassed the terminal's class gate", n)
	}
}

// TestMQTYPE_RefusedPrimary_NoQTxResolution pins the spawn gate: a query the
// ACL or a zone policy REFUSES must not drive the additional-type lookups —
// with the spawn before next.ServeDNS, a refused query still resolved up to
// DefaultMQTypeMaxQTx names upstream, teaching the upstream a name the
// policy exists to keep it from seeing (and amplifying load at the
// attacker's send rate).
func TestMQTYPE_RefusedPrimary_NoQTxResolution(t *testing.T) {
	store := mqTestStore(t)
	defer func() { _ = store.Close() }()

	counting := &countingMQResolver{}
	m := &MQType{store: store, secondary: handler.NewSecondary(store, counting, nil)}
	chain := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Rcode = dns.RcodeRefused // the shape ACL/zone policy produces
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{Req: mqQuery(t, dns.TypeAAAA, dns.TypeMX)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	// Give a prematurely-spawned QTx goroutine its scheduling window: under
	// the old spawn order the goroutines are already launched when the
	// handler returns, and Query's counter increment runs within this sleep.
	time.Sleep(200 * time.Millisecond)
	if n := counting.entered.Load(); n != 0 {
		t.Fatalf("a REFUSED primary drove %d QTx resolutions — the spawn must wait for the policy verdict", n)
	}
}

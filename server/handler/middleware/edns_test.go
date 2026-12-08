package middleware

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// malformedECSHandler serves a fixed invalid ECS option from ParseFromDNS.
type malformedECSHandler struct {
	*edns.Handler
}

func (h malformedECSHandler) ParseFromDNS(*dns.Msg) *edns.ECSOption {
	return &edns.ECSOption{Family: 3, SourcePrefix: 24, Address: []byte{1, 2, 3}}
}

// newEDNSChain wires the EDNS middleware (inner) under the Response
// middleware (outer) — the real chain order — with a pass-through next.
func newEDNSChain(t *testing.T) (*EDNS, handler.QueryHandler) {
	t.Helper()
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	m := &EDNS{edns: ednsH}
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })
	resp := &Response{edns: ednsH}
	return m, resp.Wrap(m.Wrap(next))
}

// queryMsg builds a request message with the given EDNS pseudo-options,
// packed so the EDNS middleware's full unpack pass can re-parse them.
func queryMsg(t *testing.T, pseudo ...dns.RR) *dns.Msg {
	t.Helper()
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.UDPSize = 1232
	req.Pseudo = append(req.Pseudo, pseudo...)
	if err := req.Pack(); err != nil {
		t.Fatalf("pack request: %v", err)
	}
	return req
}

// TestEDNSMiddleware_BadCookieSingleOption verifies M4: a BADCOOKIE response
// built by the EDNS middleware must not receive a second round of EDNS
// options from the Response middleware — one COOKIE option per message.
func TestEDNSMiddleware_BadCookieSingleOption(t *testing.T) {
	_, chain := newEDNSChain(t)

	// 8-byte client cookie + 15-byte server cookie (hex): the server cookie
	// length != 16 triggers the RFC 7873 BADCOOKIE path.
	req := queryMsg(t, &dns.COOKIE{Cookie: "0123456789abcdef0123456789abcde0"}) // 16 + 15 hex chars
	qctx := initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if qctx.Res.Rcode != dns.RcodeBadCookie {
		t.Fatalf("rcode = %d, want BADCOOKIE", qctx.Res.Rcode)
	}
	var cookies, subnets int
	for _, o := range qctx.Res.Pseudo {
		switch o.(type) {
		case *dns.COOKIE:
			cookies++
		case *dns.SUBNET:
			subnets++
		}
	}
	if cookies != 1 {
		t.Errorf("response carries %d COOKIE options, want 1", cookies)
	}
	if subnets > 1 {
		t.Errorf("response carries %d SUBNET options, want at most 1", subnets)
	}
}

// TestEDNSMiddleware_BadVers verifies M5: a request with EDNS version != 0
// must be answered with RCODE=BADVERS carrying an OPT (RFC 6891 §6.1.3).
func TestEDNSMiddleware_BadVers(t *testing.T) {
	_, chain := newEDNSChain(t)

	req := queryMsg(t, &dns.PADDING{})
	// Manually raise the EDNS version in the packed OPT. Layout after the
	// 2-byte Msg.Data length prefix, the 12-byte header and the 17-byte
	// question ("\x07example\x03com\x00" + qtype/qclass): OPT name "." (1)
	// + type (2) + class (2) + TTL (4).  The TTL's second octet carries the
	// version per RFC 6891 §6.1.3.
	const versionOctet = dns.MsgPrefixSize + 12 + 17 + 1 + 2 + 2 + 1
	if len(req.Data) < versionOctet+1 {
		t.Fatalf("packed message too short (%d bytes)", len(req.Data))
	}
	req.Data[versionOctet] = 1

	// Simulate the server MsgOptionUnpackQuestion: only the question
	// section was parsed, so Pseudo is empty.  The pipeline entry
	// (ServeDNS -> EnsureFullUnpack) extracts the EDNS version from the
	// wire before the chain runs — mirror it here.
	req.Pseudo = nil
	req.Version = 0
	if err := handler.EnsureFullUnpack(req); err != nil {
		t.Fatalf("entry unpack: %v", err)
	}

	qctx := initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if qctx.Res.Rcode != dns.RcodeBadVers {
		t.Fatalf("rcode = %d, want BADVERS", qctx.Res.Rcode)
	}
	if qctx.Res.UDPSize == 0 {
		t.Error("BADVERS response missing OPT (UDPSize unset)")
	}
}

// badVersRequest builds a packed request whose OPT carries EDNS version 1 —
// the RFC 6891 §6.1.3 BADVERS trigger.
func badVersRequest(t *testing.T, pseudo ...dns.RR) *dns.Msg {
	t.Helper()
	req := queryMsg(t, pseudo...)
	// Manually raise the EDNS version in the packed OPT. Layout after the
	// 2-byte Msg.Data length prefix, the 12-byte header and the 17-byte
	// question ("\x07example\x03com\x00" + qtype/qclass): OPT name "." (1)
	// + type (2) + class (2) + TTL (4).  The TTL's second octet carries the
	// version per RFC 6891 §6.1.3.
	const versionOctet = dns.MsgPrefixSize + 12 + 17 + 1 + 2 + 2 + 1
	if len(req.Data) < versionOctet+1 {
		t.Fatalf("packed message too short (%d bytes)", len(req.Data))
	}
	req.Data[versionOctet] = 1
	req.Pseudo = nil
	req.Version = 0
	if err := handler.EnsureFullUnpack(req); err != nil {
		t.Fatalf("entry unpack: %v", err)
	}
	return req
}

// TestEDNSMiddleware_BadVersPadding pins P1: on a secure transport the
// BADVERS response is PADDING-aligned to the RFC 8467 §4.1 response block
// (468) when the query opted in; on plaintext the zero-length PADDING
// carrier is kept (RFC 7830 §4).
func TestEDNSMiddleware_BadVersPadding(t *testing.T) {
	// Secure + opt-in: block-aligned (the bridge re-packs from the struct —
	// the PADDING bytes persist in Pseudo, so the wire stays aligned).
	_, chain := newEDNSChain(t)
	req := badVersRequest(t, &dns.PADDING{})
	qctx := initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1), IsSecure: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeBadVers {
		t.Fatalf("rcode = %v, want BADVERS", qctx.Res)
	}
	if qctx.Res.Data != nil {
		t.Error("BADVERS must not carry a sizing-pack Data — the bridge re-packs from the struct")
	}
	if err := qctx.Res.Pack(); err != nil {
		t.Fatalf("bridge re-pack: %v", err)
	}
	if n := len(qctx.Res.Data) - dns.MsgPrefixSize; n%config.DefaultPaddingResponseBlockSize != 0 {
		t.Errorf("secure BADVERS wire length %d not aligned to %d (RFC 8467 §4.1)", n, config.DefaultPaddingResponseBlockSize)
	}

	// Plaintext: zero-length carrier, no alignment.
	_, chain = newEDNSChain(t)
	req = badVersRequest(t, &dns.PADDING{})
	qctx = initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	foundCarrier := false
	for _, o := range qctx.Res.Pseudo {
		if p, ok := o.(*dns.PADDING); ok {
			if p.Padding != "" {
				t.Error("plaintext BADVERS must keep a zero-length PADDING (RFC 7830 §4)")
			}
			foundCarrier = true
		}
	}
	if !foundCarrier {
		t.Error("plaintext BADVERS missing the zero-length PADDING carrier")
	}

	// Secure but opted out: still just the carrier, no alignment.
	_, chain = newEDNSChain(t)
	req = badVersRequest(t) // no PADDING option — explicit opt-out
	qctx = initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1), IsSecure: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	for _, o := range qctx.Res.Pseudo {
		if p, ok := o.(*dns.PADDING); ok && p.Padding != "" {
			t.Error("client opted out — BADVERS must not pad")
		}
	}
}

// TestEDNSMiddleware_MalformedECSFormErrCarriesOPT pins E4: the RFC 7871 §6
// FORMERR for a malformed ECS option must itself carry a valid OPT (RFC 6891
// §6.1.3 requires the OPT in every reply to an EDNS query) and must not echo
// the malformed SUBNET back.
func TestEDNSMiddleware_MalformedECSFormErrCarriesOPT(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// The fork's wire parser rejects malformed families at pack/unpack time,
	// so the malformed option is injected through a ParseFromDNS stub — the
	// middleware contract under test is the same.
	stub := malformedECSHandler{Handler: ednsH}
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		t.Error("the chain must short-circuit on a malformed ECS option")
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap((&EDNS{edns: stub}).Wrap(next))

	req := queryMsg(t) // EDNS present, no SUBNET on the wire
	qctx := initQuestion(&handler.QueryContext{Req: req, ClientIP: net.IPv4(192, 0, 2, 1)})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
		t.Fatalf("rcode = %v, want FORMERR", qctx.Res)
	}
	if qctx.Res.UDPSize < 512 {
		t.Errorf("FORMERR OPT UDPSize = %d, want >= 512 (RFC 6891 §6.2.3)", qctx.Res.UDPSize)
	}
	if ecsOfPseudo(qctx.Res.Pseudo) {
		t.Error("malformed ECS option must not be echoed back")
	}
}

func ecsOfPseudo(pseudo []dns.RR) bool {
	for _, o := range pseudo {
		if _, ok := o.(*dns.SUBNET); ok {
			return true
		}
	}
	return false
}

// TestEDNSMiddleware_DefaultECSNotEchoed pins C1 (RFC 7871 §7.3): a response
// MUST NOT contain an ECS option when the query had none — the injected
// default flows OUTBOUND only (qctx.ECSOutbound), while a client-sent ECS is
// echoed.
func TestEDNSMiddleware_DefaultECSNotEchoed(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{IPv4: "192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap((&EDNS{edns: ednsH}).Wrap(next))

	t.Run("no client ECS", func(t *testing.T) {
		req := queryMsg(t) // EDNS, no SUBNET
		qctx := initQuestion(&handler.QueryContext{Req: req})
		if err := chain.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if qctx.ECSOpt == nil || qctx.ECSFromClient {
			t.Fatalf("default ECS must be injected with ECSFromClient=false, got opt=%v from_client=%t", qctx.ECSOpt, qctx.ECSFromClient)
		}
		if qctx.ECSOutbound == nil || qctx.ECSOutbound.SourcePrefix != edns.DefaultECSv4Len {
			t.Fatalf("outbound ECS = %+v, want the /24 default (flows upstream)", qctx.ECSOutbound)
		}
		if ecsOfPseudo(qctx.Res.Pseudo) {
			t.Error("response must not contain ECS when the query had none (RFC 7871 §7.3)")
		}
	})

	t.Run("client ECS echoed", func(t *testing.T) {
		req := queryMsg(t, &dns.SUBNET{Family: 1, Netmask: 32, Address: netip.MustParseAddr("203.0.113.77")})
		qctx := initQuestion(&handler.QueryContext{Req: req})
		if err := chain.ServeDNS(context.Background(), qctx); err != nil {
			t.Fatal(err)
		}
		if !qctx.ECSFromClient {
			t.Fatal("client-sent ECS must set ECSFromClient")
		}
		if !ecsOfPseudo(qctx.Res.Pseudo) {
			t.Error("client-sent ECS must be echoed (RFC 7871 §7.3)")
		}
	})
}

// TestEDNSCookieLengthGate pins the R1 P2 fix: the legal COOKIE RDATA set is
// 8 (client-only) and 16-48 (server cookie 8-40, RFC 7873 §5.2.2 as amended
// by RFC 9018 §4.2).  The old gate FORMERR'd totals >40, rejecting the
// 40-byte server cookies RFC 9018 allows.
func TestEDNSCookieLengthGate(t *testing.T) {
	for _, tc := range []struct {
		serverLen int
		wantLegal bool
	}{
		{1, false},  // total 9 → malformed
		{7, false},  // total 15 → malformed
		{8, true},   // legal 8-byte server cookie → BADCOOKIE path (unknown value)
		{16, true},  // full cookie → crypto path
		{40, true},  // RFC 9018 §4.2 max → must NOT be FORMERR
		{41, false}, // total 49 → malformed
	} {
		req := dnsutil.SetQuestion(new(dns.Msg), "cookie.example.com.", dns.TypeA)
		cookieHex := strings.Repeat("ab", 8+tc.serverLen)
		req.Pseudo = append(req.Pseudo, &dns.COOKIE{Cookie: cookieHex})

		ednsH, err := edns.NewHandler(config.ECSConfig{})
		if err != nil {
			t.Fatal(err)
		}
		m := &EDNS{edns: ednsH}
		h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
			return nil
		}))
		qctx := &handler.QueryContext{
			Req:      req,
			Qname:    "cookie.example.com.",
			Qtype:    dns.TypeA,
			ClientIP: net.ParseIP("192.0.2.1"),
			Protocol: "udp",
		}
		_ = h.ServeDNS(context.Background(), qctx)
		if tc.wantLegal {
			if qctx.Res != nil && qctx.Res.Rcode == dns.RcodeFormatError {
				t.Fatalf("serverLen=%d: FORMERR but the length is legal (RFC 9018 §4.2)", tc.serverLen)
			}
		} else if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
			t.Fatalf("serverLen=%d: rcode=%v, want FORMERR", tc.serverLen, qctx.Res)
		}
	}
}

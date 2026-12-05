package middleware

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// newResponseChain wires the Response middleware over a next handler that
// sets qctx.Res to a pre-packed response (Data populated, RR sections nil —
// the cache-hit buildFromPrePacked output).  Returns the chain and the
// request to echo.
func newResponseChain(t *testing.T, secure bool) (handler.QueryHandler, *dns.Msg) {
	t.Helper()
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed := new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	if err := packed.Pack(); err != nil {
		t.Fatalf("pack pre-packed response: %v", err)
	}
	packed.Answer = nil // pre-packed: sections unparsed
	packed.ID = 0x1234  // stale ID from cache Set() time

	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	// Response outermost over the real EDNS middleware: the parse-phase
	// contract (qctx EDNS fields populated before any short-circuit) is what
	// Response relies on for padding decisions.
	return (&Response{edns: ednsH}).Wrap((&EDNS{edns: ednsH}).Wrap(next)), req
}

// TestResponseMiddleware_PrePackedFastPath verifies the direct-wire serve:
// a pre-packed response needing no EDNS option and no zone rewrite keeps
// Data populated and gets only the client's message ID patched in.
func TestResponseMiddleware_PrePackedFastPath(t *testing.T) {
	chain, req := newResponseChain(t, false)

	qctx := (&handler.QueryContext{Req: req}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if len(qctx.Res.Data) == 0 {
		t.Fatal("fast path must keep pre-packed Data for direct serve")
	}
	if got := binary.BigEndian.Uint16(qctx.Res.Data[dns.MsgPrefixSize : dns.MsgPrefixSize+2]); got != req.ID {
		t.Fatalf("wire ID = %#x, want client ID %#x", got, req.ID)
	}
	if len(qctx.Res.Pseudo) != 0 {
		t.Errorf("fast path must not apply EDNS options, got %d", len(qctx.Res.Pseudo))
	}
}

// TestResponseMiddleware_PrePackedEDNSPath verifies that an EDE (stale-answer
// or error) forces the unpack path: Data is cleared, RRs are parsed, and the
// EDE option is appended for bridge.go to re-pack.
func TestResponseMiddleware_PrePackedEDNSPath(t *testing.T) {
	chain, req := newResponseChain(t, false)

	qctx := (&handler.QueryContext{Req: req, EDE: &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError}}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) != 0 {
		t.Error("EDNS path must clear pre-packed Data so bridge.go re-packs")
	}
	if len(qctx.Res.Answer) == 0 {
		t.Error("EDNS path must unpack the pre-packed wire into RR sections")
	}
	foundEDE := false
	for _, o := range qctx.Res.Pseudo {
		if ede, ok := o.(*dns.EDE); ok && ede.InfoCode == dns.ExtendedErrorNetworkError {
			foundEDE = true
		}
	}
	if !foundEDE {
		t.Error("EDE option not applied to response")
	}
}

// TestResponseMiddleware_PrePackedUnpackFailure (Round 6 H4): when the
// pre-packed wire fails to unpack, Data must be cleared (releasing the wire)
// so bridge.go's packSafe rebuilds a real SERVFAIL wire from the struct —
// previously the unparseable wire was served verbatim while the stats
// journal recorded SERVFAIL.
func TestResponseMiddleware_PrePackedUnpackFailure(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed := new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	if err := packed.Pack(); err != nil {
		t.Fatalf("pack pre-packed response: %v", err)
	}
	// Corrupt the wire so the answer-section unpack fails: the header still
	// promises one answer record, but its last 4 bytes (the A rdata) are gone.
	origLen := len(packed.Data)
	packed.Data = packed.Data[:origLen-4]
	packed.Answer = nil // pre-packed: sections unparsed
	packed.ID = 0x1234  // stale ID from cache Set() time

	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	// An EDE forces shouldAddEDNS, driving the unpack-for-modify path.
	qctx := (&handler.QueryContext{Req: req, EDE: &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError}}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res.Data != nil {
		t.Fatal("unpack failure must clear Data so bridge.go re-packs instead of serving the corrupt wire")
	}
	if qctx.Res.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", qctx.Res.Rcode)
	}

	// Bridge contract: empty Data → packSafe re-packs; the client must
	// receive a SERVFAIL wire, not the cached rcode in the original bytes.
	if err := qctx.Res.Pack(); err != nil {
		t.Fatalf("re-pack SERVFAIL: %v", err)
	}
	if got := qctx.Res.Data[dns.MsgPrefixSize+3] & 0x0F; got != dns.RcodeServerFailure {
		t.Fatalf("re-packed wire rcode = %d, want SERVFAIL", got)
	}
	if len(qctx.Res.Data) == origLen-4 {
		t.Fatal("bridge output must not be the original corrupt wire")
	}
}

// TestResponseMiddleware_SecurePaddingSinglePack verifies the padding
// single-pack contract: a secure response gets its PADDING option and the
// final pack leaves Data populated so bridge.go skips its own packSafe.
func TestResponseMiddleware_SecurePaddingSinglePack(t *testing.T) {
	chain, req := newResponseChain(t, true)

	qctx := (&handler.QueryContext{Req: req, IsSecure: true}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	foundPadding := false
	for _, o := range qctx.Res.Pseudo {
		if _, ok := o.(*dns.PADDING); ok {
			foundPadding = true
		}
	}
	if !foundPadding {
		t.Error("PADDING option not applied for secure response")
	}
	if len(qctx.Res.Data) == 0 {
		t.Error("padding pack must leave Data populated for direct serve (single pack)")
	}
}

// prePackedWithNSEC returns a pre-packed NODATA response whose authority
// section carries an NSEC proof (as a DO=1 upstream returns), plus the
// request it echoes.
func prePackedWithNSEC(t *testing.T) (req, packed *dns.Msg) {
	t.Helper()
	req = dnsutil.SetQuestion(new(dns.Msg), "missing.example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed = new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.RecursionAvailable = true
	packed.Ns = []dns.RR{
		&dns.NSEC{Hdr: dns.Header{Name: "alpha.example.com.", Class: dns.ClassINET, TTL: 600}, NextDomain: "zulu.example.com."},
		&dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900}, Ns: "ns1.example.com.", Mbox: "admin.example.com."},
	}
	if err := packed.Pack(); err != nil {
		t.Fatal(err)
	}
	packed.Answer = nil
	packed.Ns = nil
	packed.Extra = nil
	return req, packed
}

// TestResponseMiddleware_DNSSECFilterDO0 verifies that a DO=0 client does not
// receive DNSSEC proofs from a pre-packed entry: the wire carries NSEC, so
// the unpack+filter path must run and strip it.
func TestResponseMiddleware_DNSSECFilterDO0(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, packed := prePackedWithNSEC(t)
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		// Mirrors buildCacheResponse: the pre-packed serve gate trusts the
		// bridge-computed flag instead of rescanning the wire per hit.
		qctx.ResHasDNSSEC = true
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	qctx := (&handler.QueryContext{Req: req}).InitQuestion() // DO=0
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) != 0 {
		t.Error("DO=0 client with DNSSEC-bearing wire must take the unpack path (Data cleared)")
	}
	for _, rr := range qctx.Res.Ns {
		if dns.RRToType(rr) == dns.TypeNSEC || dns.RRToType(rr) == dns.TypeRRSIG {
			t.Errorf("DO=0 client received DNSSEC record %s", dns.TypeToString[dns.RRToType(rr)])
		}
	}
	hasSOA := false
	for _, rr := range qctx.Res.Ns {
		if dns.RRToType(rr) == dns.TypeSOA {
			hasSOA = true
		}
	}
	if !hasSOA {
		t.Error("SOA should survive the DNSSEC filter")
	}
}

// TestResponseMiddleware_DNSSECFilterDO1 verifies that a DO=1 client keeps
// the DNSSEC proofs: the unpack path runs (the response OPT must echo DO)
// but no DNSSEC filtering happens.
func TestResponseMiddleware_DNSSECFilterDO1(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, packed := prePackedWithNSEC(t)
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	qctx := (&handler.QueryContext{Req: req, ClientRequestedDNSSEC: true}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) != 0 {
		t.Error("DO=1 client must take the unpack path (Data cleared)")
	}
	foundNSEC := false
	for _, rr := range qctx.Res.Ns {
		if dns.RRToType(rr) == dns.TypeNSEC {
			foundNSEC = true
		}
	}
	if !foundNSEC {
		t.Error("DO=1 client must keep the NSEC proof")
	}
}

// TestResponseMiddleware_PrePackedFastPath_SecureTransport (R3-M1): a
// TLS-family client (isSecure=true) that sends EDNS without a PADDING option
// has opted out of padding — the pre-packed direct-wire fast path must be
// taken.  Previously qctx.IsSecure was part of shouldAddEDNS, forcing the
// unpack+re-Pack path on every secure-listener cache hit.
func TestResponseMiddleware_PrePackedFastPath_SecureTransport(t *testing.T) {
	chain, req := newResponseChain(t, false)
	// EDNS client without padding: explicitly opts out of padding.
	req.UDPSize = 1232

	qctx := (&handler.QueryContext{Req: req, IsSecure: true}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if len(qctx.Res.Data) == 0 {
		t.Error("secure transport without padding request must keep pre-packed Data (R3-M1)")
	}
	if len(qctx.Res.Pseudo) != 0 {
		t.Errorf("fast path must not apply EDNS options, got %d", len(qctx.Res.Pseudo))
	}
}

// TestResponseMiddleware_SecureLegacyClient_Pads covers the opposite side of
// R3-M1: a legacy (no-EDNS) client on a secure transport pads by default.
func TestResponseMiddleware_SecureLegacyClient_Pads(t *testing.T) {
	chain, req := newResponseChain(t, false)

	qctx := (&handler.QueryContext{Req: req, IsSecure: true}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	foundPadding := false
	for _, o := range qctx.Res.Pseudo {
		if _, ok := o.(*dns.PADDING); ok {
			foundPadding = true
		}
	}
	if !foundPadding {
		t.Error("legacy secure client must get default padding")
	}
}

// TestResponseMiddleware_TCPKeepalive pins the re-wired RFC 7828 §3.3.2
// behavior: a query carrying the EDNS TCP Keepalive option over a stream
// transport gets the session idle timeout in the response; the same query
// over UDP (§3.3.1) and an option-free query get no option at all.
func TestResponseMiddleware_TCPKeepalive(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}

	build := func(protocol string, withOption bool) *handler.QueryContext {
		req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
		req.UDPSize = 1232 // EDNS present
		if withOption {
			req.Pseudo = append(req.Pseudo, &dns.TCPKEEPALIVE{})
		}
		return (&handler.QueryContext{Req: req, Protocol: protocol}).InitQuestion()
	}
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		res := new(dns.Msg)
		zdnsutil.SetReply(res, qctx.Req)
		res.Answer = []dns.RR{&dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2.1"),
		}}
		qctx.Res = res
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	timeoutOf := func(msg *dns.Msg) (uint16, bool) {
		for _, o := range msg.Pseudo {
			if k, ok := o.(*dns.TCPKEEPALIVE); ok {
				return k.Timeout, true
			}
		}
		return 0, false
	}

	for _, tc := range []struct {
		name       string
		protocol   string
		withOption bool
		want       uint16
		wantOK     bool
	}{
		{"tcp negotiated", "tcp", true, 1200, true},
		{"dot negotiated", "tls", true, 600, true},
		{"tlcp negotiated", "tlcp", true, 600, true},
		{"udp ignores option", "udp", true, 0, false},
		{"tcp unasked", "tcp", false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qctx := build(tc.protocol, tc.withOption)
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			got, ok := timeoutOf(qctx.Res)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("keepalive option = (%d, %t), want (%d, %t)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

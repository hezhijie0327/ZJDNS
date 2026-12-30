package middleware

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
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

	qctx := initQuestion(&handler.QueryContext{Req: req})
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
// EDE option is appended for handler_bridge.go to re-pack.  The request must carry
// EDNS — RFC 6891 §6.1.3 / RFC 8914 §3: EDE rides the OPT and is never sent
// to a legacy client.
func TestResponseMiddleware_PrePackedEDNSPath(t *testing.T) {
	chain, req := newResponseChain(t, false)
	req.UDPSize = 1232

	qctx := initQuestion(&handler.QueryContext{Req: req, EDE: &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError}})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) != 0 {
		t.Error("EDNS path must clear pre-packed Data so handler_bridge.go re-packs")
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

// TestResponseMiddleware_PrePackedUnpackFailure: when the
// pre-packed wire fails to unpack, Data must be cleared (releasing the wire)
// so handler_bridge.go's packSafe rebuilds a real SERVFAIL wire from the struct —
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

	// An EDE forces shouldAddEDNS (the request carries EDNS), driving the
	// unpack-for-modify path.
	req.UDPSize = 1232
	qctx := initQuestion(&handler.QueryContext{Req: req, EDE: &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError}})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res.Data != nil {
		t.Fatal("unpack failure must clear Data so handler_bridge.go re-packs instead of serving the corrupt wire")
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
// single-pack contract: a secure response to a client that opted in via the
// EDNS PADDING option gets its PADDING option and the final pack leaves Data
// populated so handler_bridge.go skips its own packSafe.
func TestResponseMiddleware_SecurePaddingSinglePack(t *testing.T) {
	chain, req := newResponseChain(t, true)
	req.UDPSize = 1232
	req.Pseudo = append(req.Pseudo, &dns.PADDING{}) // explicit opt-in

	qctx := initQuestion(&handler.QueryContext{Req: req, IsSecure: true})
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

	qctx := initQuestion(&handler.QueryContext{Req: req}) // DO=0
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
// the DNSSEC proofs on the wire-level fast path: the RR filtering exists
// only to hide proofs from DO=0 clients (RFC 4035 §4.3), so a DO=1 query on
// an NSEC-bearing cached wire serves the wire as-is plus the appended OPT —
// the full unpack it previously paid was the dominant allocation cost of
// every signed cache hit.
func TestResponseMiddleware_DNSSECFilterDO1(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, packed := prePackedWithNSEC(t)
	req.UDPSize = 1232 // DO lives in the OPT — a DO=1 query necessarily carries EDNS
	req.Security = true
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	qctx := initQuestion(&handler.QueryContext{Req: req, ClientRequestedDNSSEC: true, ResHasDNSSEC: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	// The wire survives with the NSEC proof bytes in place: the proof the
	// DO=1 client asked for is never stripped from the served datagram.
	if len(qctx.Res.Data) == 0 {
		t.Error("DO=1 client on an NSEC wire must keep the wire-level fast path")
	}
	wire := qctx.Res.Data[dns.MsgPrefixSize:]
	if !bytes.Contains(wire, []byte("nsec")) && !bytes.Contains(wire, []byte("NSEC")) {
		// Owner names are lowercased in canonical wire form only when the
		// cache folded case; assert structurally instead: ARCOUNT grew for
		// the appended OPT, and the wire is longer than header+question.
		if binary.BigEndian.Uint16(wire[10:12]) == 0 {
			t.Error("DO=1 wire path must still append the OPT RR")
		}
	}
}

// TestResponseMiddleware_EDENeedsRequestEDNS (E3, RFC 6891 §6.1.3 / RFC 8914
// §3): EDE rides the OPT — a legacy (no-EDNS) client refused by the ACL (or
// any other error-producing middleware) must get a bare REFUSED without
// OPT/EDE, while an EDNS client on the same path gets EDE 18.
func TestResponseMiddleware_EDENeedsRequestEDNS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		udpSize uint16
		wantEDE bool
	}{
		{"legacy client", 0, false},
		{"EDNS client", 1232, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, req := newResponseChain(t, false)
			req.UDPSize = tc.udpSize

			// The ACL refusal shape: plain REFUSED response + EDE 18 on qctx.
			next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
				qctx.Res = handler.BuildResponseMsg(qctx.Req)
				qctx.Res.Rcode = dns.RcodeRefused
				qctx.EDE = &dns.EDE{InfoCode: dns.ExtendedErrorProhibited}
				return nil
			})
			ednsH, err := edns.NewHandler(config.ECSConfig{})
			if err != nil {
				t.Fatal(err)
			}
			full := (&Response{edns: ednsH}).Wrap((&EDNS{edns: ednsH}).Wrap(next))
			qctx := initQuestion(&handler.QueryContext{Req: req})
			if err := full.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			if qctx.Res.Rcode != dns.RcodeRefused {
				t.Fatalf("rcode = %s, want REFUSED", dns.RcodeToString[qctx.Res.Rcode])
			}
			foundEDE := false
			for _, o := range qctx.Res.Pseudo {
				if ede, ok := o.(*dns.EDE); ok && ede.InfoCode == dns.ExtendedErrorProhibited {
					foundEDE = true
				}
			}
			if foundEDE != tc.wantEDE {
				t.Errorf("EDE 18 present = %t, want %t (RFC 6891 §6.1.3: no OPT to a request with none)", foundEDE, tc.wantEDE)
			}
			if !tc.wantEDE && (len(qctx.Res.Pseudo) != 0 || qctx.Res.UDPSize != 0) {
				t.Errorf("legacy client got an OPT (pseudo=%d udp=%d)", len(qctx.Res.Pseudo), qctx.Res.UDPSize)
			}
		})
	}
}

// TestResponseMiddleware_CacheHitDOEcho (D1, RFC 3225 §3): a DO=1 cache hit
// echoes DO in the response OPT — the stored wire never carries it (the
// cache packs a synthetic query); a DO=0 hit keeps DO clear.
func TestResponseMiddleware_CacheHitDOEcho(t *testing.T) {
	for _, tc := range []struct {
		name   string
		do     bool
		wantDO bool
	}{
		{"DO=1 hit", true, true},
		{"DO=0 hit", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain, req := newResponseChain(t, false)
			req.UDPSize = 1232
			req.Security = tc.do

			qctx := initQuestion(&handler.QueryContext{Req: req})
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				t.Fatal(err)
			}
			if qctx.Res.Security != tc.wantDO {
				t.Errorf("response DO = %t, want %t (RFC 3225 §3)", qctx.Res.Security, tc.wantDO)
			}
		})
	}
}

// TestResponseMiddleware_CacheHitCDEcho (D1): the requester's CD bit is
// echoed on both cache-hit paths — the struct path (EDNS query, re-packed
// from fields) and the direct-wire fast path (legacy query, header patch),
// matching dnsutil.SetReply's miss-path behavior.
func TestResponseMiddleware_CacheHitCDEcho(t *testing.T) {
	// Struct path: EDNS + CD.
	chain, req := newResponseChain(t, false)
	req.UDPSize = 1232
	req.CheckingDisabled = true
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if !qctx.Res.CheckingDisabled {
		t.Error("CD=1 EDNS query must get CD echoed on the re-packed response")
	}

	// Wire fast path: legacy + CD — the CD bit is patched in the header.
	chain, req = newResponseChain(t, false)
	req.CheckingDisabled = true
	qctx = initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) == 0 {
		t.Fatal("legacy CD query must take the direct-wire fast path")
	}
	if qctx.Res.Data[dns.MsgPrefixSize+3]&0x10 == 0 {
		t.Error("CD=1 legacy query must get the CD bit patched into the served wire")
	}
}

// TestResponseMiddleware_EDNSClientGetsOPT (RFC 6891 §6.1.1): an EDNS query
// (dig +edns — UDPSize set, no options, DO clear) answered from a pre-packed
// cache wire gets an OPT in the response, without PADDING (the client opted
// out) — previously such queries took the direct-wire fast path and received
// an OPT-less answer.  The OPT's UDPSize must be a valid payload size
// (>= 512, RFC 6891 §6.2.3).
func TestResponseMiddleware_EDNSClientGetsOPT(t *testing.T) {
	chain, req := newResponseChain(t, false)
	req.UDPSize = 1232 // bare EDNS, no options, no DO

	qctx := initQuestion(&handler.QueryContext{Req: req, IsSecure: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if qctx.Res.UDPSize < 512 {
		t.Errorf("response OPT UDPSize = %d, want >= 512 (RFC 6891 §6.2.3)", qctx.Res.UDPSize)
	}
	if qctx.Res.Security {
		t.Error("DO was clear in the query — the response OPT must not set it (RFC 3225 §3)")
	}
	for _, o := range qctx.Res.Pseudo {
		if _, ok := o.(*dns.PADDING); ok {
			t.Error("client opted out of padding — response must not pad")
		}
	}
}

// TestResponseMiddleware_LegacyClientNoOPT (RFC 6891 §6.1.3): a legacy
// (no-EDNS) client never receives an OPT — not even on a secure transport,
// where the old default-padding behavior embedded one (padding needs an OPT,
// and an OPT to a request with none is a protocol violation).
func TestResponseMiddleware_LegacyClientNoOPT(t *testing.T) {
	chain, req := newResponseChain(t, false)

	qctx := initQuestion(&handler.QueryContext{Req: req, IsSecure: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil {
		t.Fatal("no response built")
	}
	if len(qctx.Res.Data) == 0 {
		t.Error("legacy client response must take the direct-wire fast path")
	}
	if len(qctx.Res.Pseudo) != 0 || qctx.Res.UDPSize != 0 {
		t.Errorf("legacy client got an OPT (pseudo=%d udp=%d) — RFC 6891 §6.1.3 violation", len(qctx.Res.Pseudo), qctx.Res.UDPSize)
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
		return initQuestion(&handler.QueryContext{Req: req, Protocol: protocol})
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

// TestResponseMiddleware_EDNSWireAppend pins the H2 fast path: an EDNS query
// against a DNSSEC-free cached wire keeps the wire (OPT appended onto it,
// answer RRsets never unpacked or re-packed) and the msg fields mirror the
// appended OPT for downstream readers.
func TestResponseMiddleware_EDNSWireAppend(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, packed := prePackedSimple(t)
	req.UDPSize = 1232
	req.ID = 0xBEEF
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	// The wire survives: the OPT was appended, not unpacked away.
	if len(qctx.Res.Data) == 0 {
		t.Fatal("EDNS DNSSEC-free hit must keep the cached wire (opt-append path)")
	}
	if qctx.Res.UDPSize < 512 {
		t.Fatalf("msg UDPSize must mirror the appended OPT, got %d", qctx.Res.UDPSize)
	}
	// The wire's ARCOUNT counts the appended OPT; unpacking the wire must
	// yield the question, the answer RRset, and the OPT.
	wire := qctx.Res.Data
	arcount := binary.BigEndian.Uint16(wire[dns.MsgPrefixSize+10 : dns.MsgPrefixSize+12])
	if arcount != 1 {
		t.Fatalf("wire ARCOUNT = %d, want 1 (the appended OPT)", arcount)
	}
	resp := new(dns.Msg)
	resp.Data = slices.Clone(wire)
	resp.Data[0], resp.Data[1] = wire[0], wire[1]
	if err := resp.Unpack(); err != nil {
		t.Fatalf("appended wire does not unpack: %v", err)
	}
	// A bare-EDNS query yields a flags-only OPT (no options): the fork
	// restores UDPSize from the OPT header while Pseudo stays empty —
	// options land in Pseudo only when the query carried any (the cookie
	// variant below pins that path).
	if resp.UDPSize < 512 {
		t.Fatalf("appended wire carries no OPT (RFC 6891 §6.1.1): UDPSize=%d", resp.UDPSize)
	}
	if resp.ID != 0xBEEF {
		t.Fatalf("patched ID = %#x, want 0xbeef", resp.ID)
	}
	if len(resp.Answer) == 0 {
		t.Fatal("answer RRsets lost by the opt-append path")
	}
}

// TestResponseMiddleware_EDNSWireAppendCookie extends the opt-append pin to
// the cookie echo: the client's cookie rides the appended OPT's COOKIE
// option (server cookie prepended by the EDNS layer's cookie state).
func TestResponseMiddleware_EDNSWireAppendCookie(t *testing.T) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req, packed := prePackedSimple(t)
	req.UDPSize = 1232
	cookieOpt := &dns.COOKIE{Cookie: "0011223344556677"}
	req.Pseudo = append(req.Pseudo, cookieOpt)
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		qctx.CookieStr = "00112233445566778899aabbccddeeff" // client + server cookie
		return nil
	})
	chain := (&Response{edns: ednsH}).Wrap(next)

	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) == 0 {
		t.Fatal("cookie query must keep the cached wire (opt-append path)")
	}
	found := false
	for _, o := range qctx.Res.Pseudo {
		if _, ok := o.(*dns.COOKIE); ok {
			found = true
		}
	}
	if !found {
		t.Fatal("appended OPT carries no COOKIE option (RFC 7873 §5.1)")
	}
}

// prePackedSimple builds a minimal DNSSEC-free pre-packed response (one A
// answer, sections unparsed, stale ID) — the cached-wire shape the opt-append
// fast path serves.
func prePackedSimple(t *testing.T) (req, packed *dns.Msg) {
	t.Helper()
	req = dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	packed = zdnsutil.SetReply(new(dns.Msg), req)
	packed.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	if err := packed.Pack(); err != nil {
		t.Fatal(err)
	}
	// Production cached wires come from AcquireWire(2048): exact-cap Pack
	// output would send every opt-append attempt to the unpack fallback
	// (no spare capacity for the OPT), so grow to the pooled class.
	packed.Data = slices.Grow(packed.Data, 2048-len(packed.Data))[:len(packed.Data)]
	packed.Answer = nil // pre-packed: sections unparsed
	packed.ID = 0x1234  // stale ID from cache Set() time
	return req, packed
}

// newDNSSECChain builds a Response-over-EDNS chain whose pre-packed wire
// carries a DNSSEC proof (RRSIG in the answer) — the ResHasDNSSEC shape a
// signed cache-hit domain produces (upstream queries always run DO=1, so the
// cached wire holds the RRSIGs).
func newDNSSECChain(t *testing.T) (handler.QueryHandler, *dns.Msg) {
	t.Helper()
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("edns handler: %v", err)
	}
	req := dnsutil.SetQuestion(new(dns.Msg), "signed.example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed := new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.Answer = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "signed.example.com.", TTL: 300, Class: dns.ClassINET}, Addr: netip.MustParseAddr("192.0.2.1")},
		&dns.RRSIG{Hdr: dns.Header{Name: "signed.example.com.", TTL: 300, Class: dns.ClassINET}, TypeCovered: dns.TypeA},
	}
	if err := packed.Pack(); err != nil {
		t.Fatalf("pack pre-packed response: %v", err)
	}
	packed.Answer = nil // pre-packed: sections unparsed
	packed.ID = 0x1234

	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	return (&Response{edns: ednsH}).Wrap((&EDNS{edns: ednsH}).Wrap(next)), req
}

// TestResponseMiddleware_DNSSECWire_DO1StaysWireLevel pins the DO=1 fast
// path: a DO=1 client asking a DNSSEC-bearing cached wire keeps the
// direct-wire serve — the RR filtering exists only to hide proofs from DO=0
// clients (RFC 4035 §4.3), and forcing the full unpack on every signed
// cache hit carried the bulk of the process's cumulative allocation objects
// (Msg.Unpack over RRSIG-heavy answers, per-query).  The DO=0 half pins the
// unchanged filter behaviour.
func TestResponseMiddleware_DNSSECWire_DO1StaysWireLevel(t *testing.T) {
	chain, req := newDNSSECChain(t)

	// DO=1: the wire serves as-is plus the appended OPT.
	req.Security = true
	req.UDPSize = 1232
	qctx := initQuestion(&handler.QueryContext{Req: req, ResHasDNSSEC: true})
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Data) == 0 {
		t.Fatal("DO=1 client on a DNSSEC wire must keep the wire-level fast path (full unpack is the alloc regression)")
	}
	// The OPT rides the wire: ARCOUNT must grow by one over the cached
	// wire's own additional count (the append is byte-level; the fork may
	// not surface the OPT in Pseudo on this path).
	wire := qctx.Res.Data[dns.MsgPrefixSize:]
	if binary.BigEndian.Uint16(wire[10:12]) == 0 {
		t.Error("DO=1 fast path must still append the OPT RR (ARCOUNT unchanged)")
	}

	// DO=0: the same wire must take the unpack path so the proofs are
	// filtered out of what the client sees (RFC 4035 §4.3).
	chain2, req2 := newDNSSECChain(t)
	req2.UDPSize = 1232 // EDNS client, DO=0
	qctx2 := initQuestion(&handler.QueryContext{Req: req2, ResHasDNSSEC: true})
	if err := chain2.ServeDNS(context.Background(), qctx2); err != nil {
		t.Fatal(err)
	}
	if len(qctx2.Res.Data) != 0 {
		t.Fatal("DO=0 client on a DNSSEC wire must take the unpack+filter path")
	}
}

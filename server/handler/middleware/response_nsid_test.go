// RFC 5001 NSID through the Response middleware chain: option-in →
// option-out, with the RFC 6891 §6.1.3 OPT gate underneath.
package middleware

import (
	"context"
	"encoding/hex"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// newNSIDChain wires Response over the real EDNS middleware; next builds a
// plain (non-pre-packed) response the way short-circuit paths do.
func newNSIDChain(t *testing.T) handler.QueryHandler {
	t.Helper()
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		return nil
	})
	return (&Response{edns: ednsH}).Wrap((&EDNS{edns: ednsH}).Wrap(next))
}

func responseNSID(t *testing.T, msg *dns.Msg) (string, bool) {
	t.Helper()
	for _, rr := range msg.Pseudo {
		if n, ok := rr.(*dns.NSID); ok {
			payload, err := hex.DecodeString(n.Nsid)
			if err != nil {
				t.Fatalf("response NSID payload is not hex: %v", err)
			}
			return string(payload), true
		}
	}
	return "", false
}

// TestResponseMiddleware_NSIDOptionInOut: a request carrying NSID gets the
// server identifier back; a request without it never does (RFC 5001 §2.2).
func TestResponseMiddleware_NSIDOptionInOut(t *testing.T) {
	chain := newNSIDChain(t)

	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "nsid.example.com.", Class: dns.ClassINET}}}
	req.UDPSize = 1232 // EDNS client
	req.Pseudo = []dns.RR{&dns.NSID{}}

	qctx := (&handler.QueryContext{Req: req}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	payload, ok := responseNSID(t, qctx.Res)
	if !ok {
		t.Fatal("NSID request did not get a response NSID option")
	}
	if payload != edns.ServerNSID() {
		t.Fatalf("response NSID = %q, want the server identifier %q", payload, edns.ServerNSID())
	}
	if len(payload) > 128 {
		t.Fatalf("response NSID payload %d bytes exceeds the sanity cap", len(payload))
	}

	// Control: no NSID in the request → none in the response.
	req2 := new(dns.Msg)
	req2.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "plain.example.com.", Class: dns.ClassINET}}}
	req2.UDPSize = 1232
	qctx2 := (&handler.QueryContext{Req: req2}).InitQuestion()
	if err := chain.ServeDNS(context.Background(), qctx2); err != nil {
		t.Fatal(err)
	}
	if _, ok := responseNSID(t, qctx2.Res); ok {
		t.Fatal("NSID emitted for a request that never asked — RFC 5001 §2.2 violation")
	}
}

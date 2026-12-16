package handler

import (
	"context"
	"testing"

	"codeberg.org/miekg/dns"
)

// TestServeDNS_NilMeta pins the entry guard: a nil RequestMeta (a latent
// contract gap — every current caller passes a literal, but the exported
// method must not panic on one) is treated as an empty meta.
func TestServeDNS_NilMeta(t *testing.T) {
	next := QueryHandlerFunc(func(_ context.Context, qctx *QueryContext) error {
		qctx.Res = BuildResponseMsg(qctx.Req)
		return nil
	})
	h := NewHandler(next, context.Background())

	req := new(dns.Msg)
	req.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}

	resp := h.ServeDNS(req, nil)
	if resp == nil {
		t.Fatal("ServeDNS returned no response for a nil meta")
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
}

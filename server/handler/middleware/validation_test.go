package middleware

import (
	"context"
	"strings"
	"testing"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

func newMsg(name string, rr dns.RR) *dns.Msg {
	msg := new(dns.Msg)
	msg.Question = []dns.RR{rr}
	return msg
}

func TestValidation_NoQuestions(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	qctx := initQuestion(&handler.QueryContext{Req: new(dns.Msg)})
	_ = h.ServeDNS(context.Background(), qctx)
	if nextCalled {
		t.Error("next should not be called for empty questions")
	}
}

func TestValidation_ValidQuery(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	qctx := initQuestion((&handler.QueryContext{
		Req: newMsg("example.com.", &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}),
	}))
	_ = h.ServeDNS(context.Background(), qctx)
	if !nextCalled {
		t.Error("next should be called for valid query")
	}
}

// TestValidation_ANY_PassesThrough verifies that ANY queries are no longer
// rejected by Validation — RFC 8482 minimal responses are synthesized by the
// Any middleware further down the chain.
func TestValidation_ANY_PassesThrough(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	qctx := initQuestion((&handler.QueryContext{
		Req: newMsg("example.com.", &dns.ANY{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}),
	}))
	_ = h.ServeDNS(context.Background(), qctx)
	if !nextCalled {
		t.Error("next should be called for ANY query (RFC 8482 minimal response)")
	}
}

// TestValidation_NXNAME_Rejected verifies that NXNAME (128) queries are
// rejected — RFC 9824 §3.5: a resolver MUST NOT forward or iterate NXNAME
// and MUST answer with FORMERR.
func TestValidation_NXNAME_Rejected(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	qctx := initQuestion((&handler.QueryContext{
		Req: newMsg("example.com.", &dns.NXNAME{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}),
	}))
	_ = h.ServeDNS(context.Background(), qctx)
	if nextCalled {
		t.Error("next should not be called for NXNAME query")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeFormatError {
		t.Errorf("rcode = %d, want RcodeFormatError (RFC 9824 §3.5 MUST)", qctx.Res.Rcode)
	}
	if qctx.EDE == nil || qctx.EDE.InfoCode != dns.ExtendedErrorInvalidQueryType {
		t.Errorf("EDE = %+v, want EDE 30 (Invalid Query Type)", qctx.EDE)
	}
}

func TestValidation_LongDomain(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	longName := strings.Repeat("a", 260) + ".com."
	qctx := initQuestion((&handler.QueryContext{
		Req: newMsg(longName, &dns.A{Hdr: dns.Header{Name: longName, Class: dns.ClassINET}}),
	}))
	_ = h.ServeDNS(context.Background(), qctx)
	if nextCalled {
		t.Error("long domain should be rejected")
	}
}

// TestWireNameLength_EscapedOctet pins the function contract (RFC 1035
// §2.3.4 counting): a \DDD escape is ONE wire octet, not three.
func TestWireNameLength_EscapedOctet(t *testing.T) {
	cases := []struct {
		name string
		want int
	}{
		{".", 1},
		{"a.", 3},          // root + length octet + label
		{"\\098.", 3},      // one escaped octet + length octet + root
		{"a.\\098b.", 6},   // (1+1) + (1+2) + root — the escape counts once
		{"\\098\\098.", 4}, // (1+2) + root — two escaped octets
	}
	for _, c := range cases {
		if got := wireNameLength(c.name); got != c.want {
			t.Errorf("wireNameLength(%q) = %d, want %d", c.name, got, c.want)
		}
	}
}

// TestValidation_EscapesAtLimitAccepted verifies a name at the RFC 1035
// §2.3.4 wire limit carrying \DDD escapes is accepted: each escape must
// count one wire octet, so the escaped presentation form cannot falsely
// trip the 255-octet rejection.
func TestValidation_EscapesAtLimitAccepted(t *testing.T) {
	m := &Validation{}
	nextCalled := false
	h := m.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))
	// 39 plain + 6 × \098 = 63 presentation chars per label — 45 wire
	// octets. Three such labels plus a 61-char label sum to a valid wire
	// name; every label and the total stay within the RFC 1035 §2.3.4
	// limits (presentation length included, per IsName).
	label := strings.Repeat("a", 39) + strings.Repeat("\\098", 6)
	name := label + "." + label + "." + label + "." + strings.Repeat("b", 61) + "."
	if wireNameLength(name) <= 0 || wireNameLength(name) > maxWireNameLen {
		t.Fatalf("test name %q has wire length %d — fixture must be within the limit", name, wireNameLength(name))
	}
	qctx := initQuestion((&handler.QueryContext{
		Req: newMsg(name, &dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET}}),
	}))
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if !nextCalled {
		t.Errorf("escaped name within the wire limit rejected (wireNameLength=%d) — \\DDD must count one octet", wireNameLength(name))
	}
}

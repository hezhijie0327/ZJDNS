package dnsutil

import (
	"testing"

	"codeberg.org/miekg/dns"
)

// jsonAPIDocRequest is the outbound query the doc decodes against.
func jsonAPIDocRequest() *dns.Msg {
	req := new(dns.Msg)
	SetQuestionAny(req, "www.example.com.", dns.TypeA)
	req.ID = 42
	return req
}

// TestJSONAPIQuestionUnescapesPresentationEscapes: a provider echoing a
// label that needs RFC 1035 presentation escapes renders it as `\DDD`
// (Cloudflare renders names without the trailing dot).  The record path
// decodes the escapes (the fork's names carry raw octets); the question
// path must do the same, or the Stack boundary check discards every valid
// answer to such a name as a question mismatch.
func TestJSONAPIQuestionUnescapesPresentationEscapes(t *testing.T) {
	doc := jsonAPIDoc{Status: 0, Question: []jsonAPIItem{{Name: `a\032b.example`, Type: 1}}}
	resp, err := doc.message(jsonAPIDocRequest())
	if err != nil {
		t.Fatalf("message: %v", err)
	}
	if len(resp.Question) != 1 {
		t.Fatalf("question count %d, want 1", len(resp.Question))
	}
	if got, want := resp.Question[0].Header().Name, "a b.example."; got != want {
		t.Fatalf("question name %q, want %q (escapes decoded to raw octets)", got, want)
	}
}

// TestJSONAPIDocQuestionNotAliased: the fallback that reuses the request's
// question (the provider echoed none) must copy it — a downstream mutation
// of the response's question must not rewrite the caller's query message.
func TestJSONAPIDocQuestionNotAliased(t *testing.T) {
	req := jsonAPIDocRequest()
	doc := jsonAPIDoc{Status: 0, RA: true}
	resp, err := doc.message(req)
	if err != nil {
		t.Fatalf("message: %v", err)
	}
	resp.Question[0].Header().Name = "tampered.example."
	if got := req.Question[0].Header().Name; got != "www.example.com." {
		t.Fatalf("request question mutated to %q — the response aliases the caller's slice", got)
	}
}

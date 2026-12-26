package middleware

import (
	"bytes"
	"context"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// algoCaptureResolver is a handler.Resolver stub capturing the question the
// Resolution middleware passes down.
type algoCaptureResolver struct {
	question handler.Question
}

func (r *algoCaptureResolver) Query(_ context.Context, question handler.Question, _ *edns.ECSOption) *resolver.QueryResult {
	r.question = question
	return &resolver.QueryResult{Rcode: dns.RcodeNameError}
}

func (r *algoCaptureResolver) UpstreamServers() []*config.UpstreamServer { return nil }

func (r *algoCaptureResolver) IsTrustedRootKeyTag(uint16) bool { return false }

// TestEDNSMiddleware_ParsesAlgoSignal verifies the request's RFC 6975
// DAU/DHU/N3U options land on the query context, and the Resolution
// middleware rides them onto the Question for the §4.2.2 non-validating
// relay.
func TestEDNSMiddleware_ParsesAlgoSignal(t *testing.T) {
	ednsM, _ := newEDNSChain(t)
	capture := &algoCaptureResolver{}
	full := ednsM.Wrap((&Resolution{resolver: capture}).Wrap(handler.QueryHandlerFunc(
		func(_ context.Context, _ *handler.QueryContext) error { return nil })))

	req := queryMsg(t,
		&dns.DAU{AlgCode: []byte{8, 13}},
		&dns.DHU{AlgCode: []byte{2}},
		&dns.N3U{AlgCode: []byte{1}},
	)
	qctx := initQuestion(&handler.QueryContext{Req: req})
	if err := full.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}

	sig := qctx.AlgoSignal
	if sig == nil {
		t.Fatal("query context carries no algorithm signal")
	}
	if !bytes.Equal(sig.DAU, []byte{8, 13}) || !bytes.Equal(sig.DHU, []byte{2}) || !bytes.Equal(sig.N3U, []byte{1}) {
		t.Fatalf("signal = %+v, want DAU [8 13] DHU [2] N3U [1]", sig)
	}
	if capture.question.Algo != sig {
		t.Fatalf("Question.Algo = %+v, want the parsed signal", capture.question.Algo)
	}

	// Option-free request → no signal anywhere.
	capture.question = handler.Question{}
	req = queryMsg(t)
	qctx = initQuestion(&handler.QueryContext{Req: req})
	if err := full.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if qctx.AlgoSignal != nil {
		t.Fatalf("option-free request parsed a signal %+v", qctx.AlgoSignal)
	}
	if capture.question.Algo != nil {
		t.Fatalf("Question.Algo = %+v, want nil", capture.question.Algo)
	}
}

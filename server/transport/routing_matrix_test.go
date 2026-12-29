// The outbound routing matrix: one table pinning, for every upstream
// protocol, which line the Stack routes to, which sibling the fallback
// middleware composes, and the recursive-is-not-a-line contract.  The raw
// lines are replaced with recording stubs BEFORE ComposeStack — routing is
// a composition property, so the middleware composes around the stubs and
// no live protocol servers are needed (the per-line live behavior lives in
// the line packages' own tests).

package transport_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/transport"
	"zjdns/server/transport/middleware"

	"codeberg.org/miekg/dns"
	dnsutil "codeberg.org/miekg/dns/dnsutil"
)

// matrixError is a const-comparable error for the matrix.
type matrixError string

var errMatrixPrimary = matrixError("matrix primary failure")

func (e matrixError) Error() string { return string(e) }

// matrixQuery builds the matrix's A query.
func matrixQuery() *dns.Msg {
	return dnsutil.SetQuestion(new(dns.Msg), "matrix.example.com.", dns.TypeA)
}

// lowercasedEcho answers q with a reply whose question name is lowercased
// — the case-rewriting middlebox shape (the caps mismatch case).
func lowercasedEcho(q *dns.Msg) *dns.Msg {
	resp := zdnsutil.SetReply(new(dns.Msg), q)
	if len(resp.Question) > 0 {
		name := []byte(resp.Question[0].Header().Name)
		for i, c := range name {
			if c >= 'A' && c <= 'Z' {
				name[i] = c + ('a' - 'A')
			}
		}
		resp.Question[0].Header().Name = string(name)
	}
	return resp
}

// stubStack builds a composed Stack whose raw lines are recording stubs:
// every line records its hit and fails with the canned primary error —
// the all-fail matrix the fallback rows drive.
func stubStack(tb testing.TB) (stack *transport.Stack, hits map[string]*atomic.Int32) {
	tb.Helper()
	stack = transport.NewStack()
	tb.Cleanup(func() { stack.Close() })
	hits = map[string]*atomic.Int32{}
	for _, name := range stack.LineNames() {
		hits[name] = &atomic.Int32{}
		nm := name
		stack.WrapLine(nm, func(transport.Transport) transport.Transport {
			return transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
				hits[nm].Add(1)
				return &transport.Response{Protocol: nm, Error: errMatrixPrimary}, errMatrixPrimary
			})
		})
	}
	middleware.ComposeStack(stack)
	return stack, hits
}

// TestRoutingMatrix pins the route of every upstream protocol through a
// composed Stack: the line hit, the fallback sibling hit on primary
// failure, and the loud rejection of the one protocol that is not a line
// (recursive — the resolver dispatches it before the Stack ever sees it).
func TestRoutingMatrix(t *testing.T) {
	// The catalog: every transport protocol except recursive must resolve
	// to its own line; recursive must NOT be one.
	for _, d := range config.TransportProtocols() {
		if d.Name == config.ProtoRecursive {
			continue
		}
		t.Run(d.Name+"/line-present", func(t *testing.T) {
			s := transport.NewStack()
			defer s.Close()
			if s.Line(d.Name) == nil {
				t.Fatalf("protocol %s has no catalog line", d.Name)
			}
		})
	}
	t.Run(config.ProtoRecursive+"/no-line", func(t *testing.T) {
		s := transport.NewStack()
		defer s.Close()
		if s.Line(config.ProtoRecursive) != nil {
			t.Fatal("recursive must not be a catalog line (resolver-dispatched mode)")
		}
	})

	rows := []struct {
		proto    string
		fallback string // the sibling line the spec composes ("" = none)
	}{
		{config.ProtoUDP, config.ProtoTCP},
		{config.ProtoTCP, ""},
		{config.ProtoTLS, ""},
		{config.ProtoQUIC, ""},
		{config.ProtoHTTPS, ""},
		{config.ProtoJSON, ""},
		{config.ProtoHTTP3, ""},
		{config.ProtoDTLS, config.ProtoTLS},
		{config.ProtoTLCP, ""},
		{config.ProtoHTTPTLCP, ""},
		{config.ProtoDTLCP, config.ProtoTLCP},
		{config.ProtoDNSCrypt, config.ProtoDNSCryptTCP},
		{config.ProtoDNSCryptTCP, ""},
		{config.ProtoODoH, ""},
		{config.ProtoODoH3, ""},
		{config.ProtoODoHTLCP, ""},
	}
	if len(rows) != 16 {
		t.Fatalf("matrix rows = %d, want the 16 network lines", len(rows))
	}

	for _, row := range rows {
		t.Run(row.proto+"/error-fires-fallback", func(t *testing.T) {
			s, hits := stubStack(t)
			srv := &config.UpstreamServer{Address: "matrix.example.com:53", Protocol: row.proto, ServerName: "matrix.example.com"}
			res := s.ExecuteQuery(t.Context(), matrixQuery(), srv)
			if res.Error == nil {
				t.Fatal("the all-fail matrix must surface an error")
			}
			if hits[row.proto].Load() != 1 {
				t.Errorf("primary line %s hit %d times, want exactly 1", row.proto, hits[row.proto].Load())
			}
			if row.fallback == "" {
				// No sibling: the primary error travels (labelled).
				if !containsErr(res.Error, errMatrixPrimary) {
					t.Errorf("error lost the root cause: %v", res.Error)
				}
				return
			}
			if hits[row.fallback].Load() != 1 {
				t.Errorf("fallback line %s hit %d times, want exactly 1", row.fallback, hits[row.fallback].Load())
			}
			// The root cause stays in the joined error (never hidden behind
			// the fallback's own failure).
			if !containsErr(res.Error, errMatrixPrimary) {
				t.Errorf("joined error lost the primary root cause: %v", res.Error)
			}
		})
	}

	// The datagram upgrade: a truncated UDP answer fires udp→tcp even when
	// the primary succeeded (the full response must come from the stream).
	t.Run(config.ProtoUDP+"/truncated-fires-fallback", func(t *testing.T) {
		s := transport.NewStack()
		defer s.Close()
		tcpHits := &atomic.Int32{}
		s.WrapLine(config.ProtoTCP, func(transport.Transport) transport.Transport {
			return transport.TransportFunc(func(_ context.Context, q *transport.Query) (*transport.Response, error) {
				tcpHits.Add(1)
				return &transport.Response{Protocol: config.ProtoTCP, Msg: zdnsutil.SetReply(new(dns.Msg), q.Msg)}, nil
			})
		})
		s.WrapLine(config.ProtoUDP, func(transport.Transport) transport.Transport {
			return transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
				return &transport.Response{Protocol: config.ProtoUDP, Msg: &dns.Msg{Truncated: true}}, nil
			})
		})
		middleware.ComposeStack(s)

		srv := &config.UpstreamServer{Address: "matrix.example.com:53", Protocol: config.ProtoUDP}
		res := s.ExecuteQuery(t.Context(), matrixQuery(), srv)
		if res.Error != nil {
			t.Fatalf("truncated UDP with healthy TCP fallback must succeed: %v", res.Error)
		}
		if tcpHits.Load() != 1 {
			t.Errorf("tcp fallback hit %d times, want 1", tcpHits.Load())
		}
		if res.Protocol != config.ProtoTCP {
			t.Errorf("successful fallback answer labelled %q, want tcp", res.Protocol)
		}
	})

	// Capsguard is the outermost datagram middleware: a case-mismatched
	// response retries once unrandomized (the whole pipeline re-runs).
	t.Run(config.ProtoUDP+"/caps-mismatch-retries", func(t *testing.T) {
		s := transport.NewStack()
		defer s.Close()
		hits := &atomic.Int32{}
		s.WrapLine(config.ProtoUDP, func(transport.Transport) transport.Transport {
			return transport.TransportFunc(func(_ context.Context, q *transport.Query) (*transport.Response, error) {
				hits.Add(1)
				return &transport.Response{Protocol: config.ProtoUDP, Msg: lowercasedEcho(q.Msg)}, nil
			})
		})
		middleware.ComposeStack(s)

		srv := &config.UpstreamServer{Address: "matrix.example.com:53", Protocol: config.ProtoUDP, Defense: []string{config.DefenseCapsguard}}
		res := s.ExecuteQuery(t.Context(), matrixQuery(), srv)
		if res.Error != nil {
			t.Fatalf("unrandomized retry must serve the echo: %v", res.Error)
		}
		if hits.Load() != 2 {
			t.Errorf("udp line hit %d times, want 2 (randomized + unrandomized retry)", hits.Load())
		}
	})

	// ComposeStack must snapshot raw lines before wrapping with CapsGuard:
	// regardless of map iteration order, a UDP→TCP fallback with capsguard
	// enabled must NOT pass through a second inner CapsGuard (which would
	// re-randomize and retry against the already-randomized name).
	t.Run(config.ProtoUDP+"/fallback-single-caps-wrap", func(t *testing.T) {
		for range 20 {
			s := transport.NewStack()
			tcpHits := &atomic.Int32{}
			s.WrapLine(config.ProtoUDP, func(transport.Transport) transport.Transport {
				return transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
					return &transport.Response{Protocol: config.ProtoUDP, Error: errMatrixPrimary}, errMatrixPrimary
				})
			})
			s.WrapLine(config.ProtoTCP, func(transport.Transport) transport.Transport {
				return transport.TransportFunc(func(_ context.Context, q *transport.Query) (*transport.Response, error) {
					tcpHits.Add(1)
					return &transport.Response{Protocol: config.ProtoTCP, Msg: lowercasedEcho(q.Msg)}, nil
				})
			})
			middleware.ComposeStack(s)

			srv := &config.UpstreamServer{Address: "matrix.example.com:53", Protocol: config.ProtoUDP, Defense: []string{config.DefenseCapsguard}}
			res := s.ExecuteQuery(t.Context(), matrixQuery(), srv)
			s.Close()
			if res.Error != nil {
				t.Fatalf("fallback + caps retry failed: %v", res.Error)
			}
			// Exactly 2 TCP hits: 1st randomized fallback (lowercased mismatch) +
			// 2nd unrandomized outer CapsGuard retry.  A double-wrapped TCP line
			// would hit 3 or 4 times.
			if got := tcpHits.Load(); got != 2 {
				t.Fatalf("tcp fallback hit %d times, want exactly 2 (double CapsGuard wrap detected)", got)
			}
		}
	})
}

// containsErr reports whether err's chain carries the root cause (the
// joined errors are walked manually — errors.Is stops at the first match
// and the matrix wants a definitive containment check).
func containsErr(err, cause error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, cause) {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range multi.Unwrap() {
			if containsErr(e, cause) {
				return true
			}
		}
		return false
	}
	u, ok := err.(interface{ Unwrap() error })
	if !ok {
		return false
	}
	return containsErr(u.Unwrap(), cause)
}

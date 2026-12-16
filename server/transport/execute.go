// Protocol dispatch: routing a query to its line.  The lines resolve
// through the registry (Stack.lines) with the defense middleware composed
// around them — the cross-line fallbacks (DNSCrypt→TCP, UDP→TCP on TC,
// DTLS→TLS, DTLCP→TLCP) are fallback Middleware wrapped at composition
// time, so this layer is a pure table hop.

package transport

import (
	"context"
	"errors"
	"fmt"
	"time"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// ErrQuestionMismatch reports a response whose question does not echo the
// query's (RFC 7766 §7) — rejected at the Stack boundary so every line
// matches the plain paths' discipline, not just the ID check.
var ErrQuestionMismatch = errors.New("response question does not match the query")

// execute performs one DNS exchange attempt: deadline wrapping and line
// dispatch.  The 0x20 randomization lives in the caps middleware around
// every line, and Duration is accounted in ExecuteQuery so a middleware
// retry measures the combined attempts.
func (s *Stack) execute(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *Result {
	// Avoid a nested timeout timer when the caller already carries a tighter
	// deadline (recursive resolution wraps every NS query in a 9s deadline) —
	// a second WithTimeout duplicated the timer + context per query (a
	// dominant allocation under full guards).
	queryCtx := ctx
	var cancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > s.timeout {
		queryCtx, cancel = context.WithTimeout(ctx, s.timeout)
	}
	if cancel != nil {
		defer cancel()
	}

	// Protocol is normalized to lowercase at registration (ConfigureServers);
	// the per-query ToLower scan is gone from the upstream hot path.
	protocol := server.Protocol

	if config.IsSecureProtocol(protocol) && server.SkipTLSVerify {
		if _, loaded := s.skipVerifyWarned.LoadOrStore(server.ServerName, struct{}{}); !loaded {
			log.Warnf("UPSTREAM: TLS verification disabled for %s — connection is vulnerable to MITM attacks", server.ServerName)
		}
	}

	resp, err := s.exchangeLine(queryCtx, protocol, &Query{Msg: msg, Server: server})

	result := &Result{
		Server:   server.Address,
		Protocol: resp.Protocol,
		Response: resp.Msg,
		Error:    err,
	}
	return result
}

// exchangeLine routes one exchange through the named line, mapping the
// registry Transport's Response into the dispatcher's shapes.
func (s *Stack) exchangeLine(ctx context.Context, protocol string, q *Query) (*Response, error) {
	line, ok := s.lines[protocol]
	if !ok {
		return &Response{Protocol: protocol}, fmt.Errorf("unsupported protocol: %s", protocol)
	}
	resp, err := line.Exchange(ctx, q)
	// One boundary check for every line (RFC 7766 §7): the authenticated
	// single-exchange paths verify the response ID (DoQ: ID-0), the AEAD tag
	// or the nonce only, so a mis-keyed DoH cache entry or a stale pooled
	// response could otherwise be served for the wrong question.  The plain
	// paths already ran MatchQuestion — a second check is a no-op for them.
	// Case-insensitive (dns.EqualName), so CapsGuard's 0x20 case restore
	// never trips it.
	if err == nil && resp.Msg != nil && len(q.Msg.Question) == 1 && !MatchQuestion(resp.Msg, q.Msg) {
		if _, warned := s.mismatchWarned.LoadOrStore(q.Server.Address, struct{}{}); !warned {
			log.Warnf("UPSTREAM: %s response question mismatch from %s — discarded (RFC 7766 §7)", protocol, q.Server.Address)
		}
		return &Response{Protocol: protocol}, ErrQuestionMismatch
	}
	return resp, err
}

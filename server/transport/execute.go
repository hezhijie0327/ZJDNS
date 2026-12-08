// Protocol dispatch: routing a query to its line.  The lines resolve
// through the registry (Stack.lines) with the defense middleware composed
// around them — the cross-line fallbacks (DNSCrypt→TCP, UDP→TCP on TC,
// DTLS→TLS, DTLCP→TLCP) are fallback Middleware wrapped at composition
// time, so this layer is a pure table hop.

package transport

import (
	"context"
	"fmt"
	"time"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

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
	// Datagram lines carry the per-query defense verdict; the secure path
	// keeps the legacy dispatcher's dropped-verified shape.
	if !config.IsSecureProtocol(protocol) {
		result.Verified = resp.Verified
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
	return line.Exchange(ctx, q)
}

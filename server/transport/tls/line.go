// Line registration: the tls/quic/https/http3/dtls lines resolve through
// the shared tls client, memoized per Deps; the factories also publish the
// ODoH hop builders the odoh lines consume (Deps wiring slots).

package tls

import (
	"context"
	"net/http"
	"sync"
	"zjdns/config"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// lineTransport is one tls-family line.  WarmUp carries the per-line
// pre-warm (TLS/QUIC/HTTPS/HTTP3; DTLS has none yet).
type lineTransport struct {
	c    *Client
	line string
}

var (
	lineMu     sync.Mutex
	lineDeps   *transport.Deps
	lineClient *Client
)

// clientFor memoizes the tls client per Deps and publishes its ODoH hop
// builders into the Deps wiring slots.
func clientFor(deps *transport.Deps) *Client {
	lineMu.Lock()
	defer lineMu.Unlock()
	if lineDeps == deps && lineClient != nil {
		return lineClient
	}
	// The shared DoH/DoH3 HTTP base clients are tls-family resources —
	// built here, not in Deps (only this package and its ODoH hops ride
	// them).
	dohClient := &http.Client{
		Timeout: config.DefaultDNSQueryTimeout,
		Transport: &http.Transport{
			MaxIdleConns:          config.DefaultMaxIdleConns,
			MaxIdleConnsPerHost:   config.DefaultMaxIdleConnsPerHost,
			MaxConnsPerHost:       config.DefaultHTTPClientMaxConnsPerHost,
			IdleConnTimeout:       config.DefaultHTTPClientIdleTimeout,
			TLSHandshakeTimeout:   config.DefaultHTTPClientHandshakeTimeout,
			ResponseHeaderTimeout: config.DefaultHTTPClientResponseHeaderTimeout,
			DisableCompression:    true,
			ForceAttemptHTTP2:     true,
		},
	}
	doh3Client := &http.Client{Timeout: config.DefaultDNSQueryTimeout}
	c := New(dohClient, doh3Client, deps.DOTPool, deps.QUICPool, deps.TLSSessions, deps.QUICSessions, deps.DTLSSessions, deps.ProxyFor, deps.Timeout)
	deps.Expose(c)
	deps.ODoHTLSHops = c.ODoHTLSHops
	deps.ODoHH3Hops = c.ODoHH3Hops
	deps.ODoHETLSConfig = c.eTLSClientConfig
	lineDeps, lineClient = deps, c
	return c
}

// Exchange performs one exchange over the line's record layer.
func (t lineTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	var resp *dns.Msg
	var err error
	switch t.line {
	case config.ProtoQUIC:
		resp, err = t.c.ExecuteQUIC(ctx, q.Msg, q.Server)
	case config.ProtoHTTPS:
		resp, err = t.c.ExecuteHTTPS(ctx, q.Msg, q.Server)
	case config.ProtoJSON:
		resp, err = t.c.ExecuteJSONAPI(ctx, q.Msg, q.Server)
	case config.ProtoJSON3:
		resp, err = t.c.ExecuteJSONAPIHTTP3(ctx, q.Msg, q.Server)
	case config.ProtoHTTP3:
		resp, err = t.c.ExecuteHTTP3(ctx, q.Msg, q.Server)
	case config.ProtoDTLS:
		resp, err = t.c.ExecuteDTLS(ctx, q.Msg, q.Server)
	default:
		resp, err = t.c.ExecuteTLS(ctx, q.Msg, q.Server)
	}
	return &transport.Response{Msg: resp, Protocol: t.line, Error: err}, err
}

// WarmUp pre-establishes the line's transport connections.  DTLS has no
// warmer: the default case dials TCP (WarmUpTLS, NextProto dot) — a doomed
// dial against a UDP/DTLS address, so it falls to warmup.go's explicit
// "no warm-up implemented" gap log instead.
func (t lineTransport) WarmUp(ctx context.Context, server *config.UpstreamServer) {
	switch t.line {
	case config.ProtoQUIC:
		t.c.WarmUpQUIC(ctx, server)
	case config.ProtoHTTPS, config.ProtoJSON:
		t.c.WarmUpHTTPS(ctx, server)
	case config.ProtoHTTP3, config.ProtoJSON3:
		t.c.WarmUpHTTP3(ctx, server)
	case config.ProtoDTLS:
		// No DTLS warmer (see the doc comment).
	default:
		t.c.WarmUpTLS(ctx, server)
	}
}

func init() {
	for _, line := range []string{config.ProtoTLS, config.ProtoQUIC, config.ProtoHTTPS, config.ProtoJSON, config.ProtoJSON3, config.ProtoHTTP3, config.ProtoDTLS} {
		transport.Register(line, func(deps *transport.Deps) (transport.Transport, error) {
			return lineTransport{c: clientFor(deps), line: line}, nil
		})
	}
}

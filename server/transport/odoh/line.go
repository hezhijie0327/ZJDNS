// Line registration: the odoh/odoh3/odoh-tlcp lines resolve through the
// shared odoh client, memoized per Deps.  The hop builders come from the
// Deps wiring slots the record-layer factories published (tls family for
// odoh/odoh3, the TLCP client for odoh-tlcp) — this package never imports
// a record layer.

package odoh

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"zjdns/config"
	"zjdns/server/transport"

	eTLS "gitlab.com/go-extension/tls"
)

// lineTransport is one odoh line.  WarmUp prefetches the target key configs
// (transport-independent — the TLS-family fetch serves every line).
type lineTransport struct {
	c    *Client
	line string
	deps *transport.Deps
}

var (
	lineMu     sync.Mutex
	lineDeps   *transport.Deps
	lineClient *Client
)

// clientFor memoizes the odoh client per Deps, consuming the hop builders
// the record-layer factories published.
func clientFor(deps *transport.Deps) *Client {
	lineMu.Lock()
	defer lineMu.Unlock()
	if lineDeps == deps && lineClient != nil {
		return lineClient
	}
	tlsHops, _ := deps.ODoHTLSHops.(func(*config.UpstreamServer) HopBuilder)
	h3Hops, _ := deps.ODoHH3Hops.(func(*config.UpstreamServer) HopBuilder)
	etls, _ := deps.ODoHETLSConfig.(func(*config.UpstreamServer) *eTLS.Config)
	if tlsHops == nil || h3Hops == nil || etls == nil {
		panic("transport/odoh: hop builders missing from Deps — the tls-family factories must build before the odoh lines")
	}
	c := New(Config{
		HopFor: func(server *config.UpstreamServer) HopBuilder {
			if server.Protocol == config.ProtoODoH3 {
				return h3Hops(server)
			}
			return tlsHops(server)
		},
		ETLSConfig: etls,
	})
	lineDeps, lineClient = deps, c
	return c
}

// Exchange performs one exchange: odoh/odoh3 ride the tls-family hop
// builders, odoh-tlcp rides the TLCP client's hop provider.
func (t lineTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	if t.line != config.ProtoODoHTLCP {
		resp, err := t.c.Execute(ctx, q.Msg, q.Server)
		return &transport.Response{Msg: resp, Protocol: t.line, Error: err}, err
	}
	var newClient func(host, name string) *http.Client
	if t.deps != nil && t.deps.ODoHTLCPHop != nil {
		if provider, ok := t.deps.ODoHTLCPHop.(func(*config.UpstreamServer) func(host, name string) *http.Client); ok && provider != nil {
			newClient = provider(q.Server)
		}
	}
	if newClient == nil {
		// Fail closed: a missing or mistyped hop provider would otherwise
		// reach the exchange as a nil NewClient and panic every query on
		// the line (the tls-family builders guard loudly at construction).
		err := errors.New("odoh-tlcp transport: TLCP hop not wired")
		return &transport.Response{Protocol: t.line, Error: err}, err
	}
	resp, err := t.c.ExecuteWith(ctx, q.Msg, q.Server, newClient)
	return &transport.Response{Msg: resp, Protocol: t.line, Error: err}, err
}

// WarmUp prefetches the target key configs.
func (t lineTransport) WarmUp(ctx context.Context, server *config.UpstreamServer) {
	t.c.WarmUp(ctx, server)
}

func init() {
	for _, line := range []string{config.ProtoODoH, config.ProtoODoH3, config.ProtoODoHTLCP} {
		transport.Register(line, func(deps *transport.Deps) (transport.Transport, error) {
			return lineTransport{c: clientFor(deps), line: line, deps: deps}, nil
		})
	}
}

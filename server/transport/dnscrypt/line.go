// Line registration: the dnscrypt line (UDP with internal TCP escalation)
// and the dnscrypt-tcp line (forced TCP) share one client, memoized per
// Deps.

package dnscrypt

import (
	"context"
	"sync"
	"zjdns/config"
	"zjdns/server/transport"
)

// lineTransport is one dnscrypt line; useTCP pins the exchange transport
// (the UDP line still escalates to TCP internally on truncation).
type lineTransport struct {
	c      *Client
	useTCP bool
}

var (
	lineMu     sync.Mutex
	lineDeps   *transport.Deps
	lineClient *Client
)

// clientFor memoizes the dnscrypt client per Deps.
func clientFor(deps *transport.Deps) *Client {
	lineMu.Lock()
	defer lineMu.Unlock()
	if lineDeps == deps && lineClient != nil {
		return lineClient
	}
	c := New(deps.ProxyFor)
	deps.Expose(c)
	lineDeps, lineClient = deps, c
	return c
}

// Exchange performs one exchange; the UDP line resolves TC internally
// (padding escalation, then a TCP retry).
func (t lineTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	proto := config.ProtoDNSCrypt
	if t.useTCP {
		proto = config.ProtoDNSCryptTCP
	}
	resp, err := t.c.Execute(ctx, q.Msg, q.Server, t.useTCP)
	return &transport.Response{Msg: resp, Protocol: proto, Verified: true, Error: err}, err
}

// WarmUp prefetches the target's certificates.
func (t lineTransport) WarmUp(ctx context.Context, server *config.UpstreamServer) {
	t.c.WarmUp(ctx, server)
}

func init() {
	transport.Register(config.ProtoDNSCrypt, func(deps *transport.Deps) (transport.Transport, error) {
		return lineTransport{c: clientFor(deps)}, nil
	})
	transport.Register(config.ProtoDNSCryptTCP, func(deps *transport.Deps) (transport.Transport, error) {
		return lineTransport{c: clientFor(deps), useTCP: true}, nil
	})
}

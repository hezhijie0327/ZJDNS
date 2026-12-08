// Line registration: the udp and tcp lines resolve through the shared
// plain client, memoized per Deps so one Stack shares one pool set.

package plain

import (
	"context"
	"sync"
	"zjdns/config"
	"zjdns/server/transport"
)

// lineTransport is one plain line: the datagram discipline on udp
// (collect-window defense verdicts), the deterministic stream on tcp.
type lineTransport struct {
	c    *Client
	line string
}

var (
	lineMu     sync.Mutex
	lineDeps   *transport.Deps
	lineClient *Client
)

// clientFor memoizes the plain client per Deps — one Stack, one client.
func clientFor(deps *transport.Deps) *Client {
	lineMu.Lock()
	defer lineMu.Unlock()
	if lineDeps == deps && lineClient != nil {
		return lineClient
	}
	c := New(deps.TCPPool, deps.ProxyFor, deps.Timeout)
	deps.Expose(c)
	lineDeps, lineClient = deps, c
	return c
}

// Exchange performs one exchange: the deterministic stream on tcp, the
// datagram discipline (collect-window defense verdicts) on udp.
func (t lineTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	if t.line == config.ProtoTCP {
		resp, err := t.c.ExecuteTCP(ctx, q.Msg, q.Server)
		return &transport.Response{Msg: resp, Protocol: config.ProtoTCP, Verified: true, Error: err}, err
	}
	resp, verified, err := t.c.ExecuteUDP(ctx, q.Msg, q.Server)
	return &transport.Response{Msg: resp, Protocol: config.ProtoUDP, Verified: verified, Error: err}, err
}

func init() {
	transport.Register(config.ProtoUDP, func(deps *transport.Deps) (transport.Transport, error) {
		return lineTransport{c: clientFor(deps), line: config.ProtoUDP}, nil
	})
	transport.Register(config.ProtoTCP, func(deps *transport.Deps) (transport.Transport, error) {
		return lineTransport{c: clientFor(deps), line: config.ProtoTCP}, nil
	})
}

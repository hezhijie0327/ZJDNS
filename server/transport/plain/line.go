// Line registration: the udp and tcp lines resolve through the shared
// plain client, memoized per Deps so one Stack shares one pool set.

package plain

import (
	"context"
	"sync"
	"zjdns/config"
	"zjdns/server/defense"
	"zjdns/server/transport"
)

// lineTransport is one plain line: the datagram discipline on udp
// (collect-window defense verdicts), the deterministic stream on tcp.
type lineTransport struct {
	c    *Client
	line string
}

// udpLine is the udp line plus the pooled-socket collect capability: the
// transport/middleware CollectGuard type-asserts this at composition and
// drives the spoof/hop state machines over it.  The tcp line deliberately
// does not implement the capability — a datagram discipline on a stream
// line would dial UDP sockets for TCP upstreams.
type udpLine struct {
	lineTransport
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
// single-read datagram discipline on udp (the collect defense is the
// CollectGuard middleware composed around the udp line).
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
		return udpLine{lineTransport{c: clientFor(deps), line: config.ProtoUDP}}, nil
	})
	transport.Register(config.ProtoTCP, func(deps *transport.Deps) (transport.Transport, error) {
		return lineTransport{c: clientFor(deps), line: config.ProtoTCP}, nil
	})
}

// AcquireCollect implements transport.DatagramCollect.
func (t udpLine) AcquireCollect(ctx context.Context, server *config.UpstreamServer) (transport.CollectSocket, error) {
	return t.c.AcquireCollect(ctx, server)
}

// EvictDead implements transport.DatagramCollect.
func (t udpLine) EvictDead(cs transport.CollectSocket) { t.c.EvictDead(cs) }

// HopGuard implements transport.DatagramCollect.
func (t udpLine) HopGuard() *defense.HopGuard { return t.c.HopGuard() }

// WarnCaptureUnavailable implements transport.DatagramCollect.
func (t udpLine) WarnCaptureUnavailable(addr string) { t.c.WarnCaptureUnavailable(addr) }

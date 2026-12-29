// Line registration: the tlcp/http-tlcp/dtlcp lines resolve through the
// shared tlcp client, memoized per Deps; the http-tlcp factory publishes
// the ODoH-over-TLCP hop provider the odoh-tlcp line consumes.

package tlcp

import (
	"context"
	"sync"
	"zjdns/config"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// lineTransport is one tlcp-family line.  No pre-warm yet: the first query
// pays the full handshake.
type lineTransport struct {
	c    *Client
	line string
}

var (
	lineMu     sync.Mutex
	lineDeps   *transport.Deps
	lineClient *Client
)

// clientFor memoizes the tlcp client per Deps and publishes the ODoH hop
// provider into the Deps wiring slot.
func clientFor(deps *transport.Deps) *Client {
	lineMu.Lock()
	defer lineMu.Unlock()
	if lineDeps == deps && lineClient != nil {
		return lineClient
	}
	c := New(deps.ProxyFor, deps.Timeout)
	deps.Expose(c)
	deps.ODoHTLCPHop = c.ODoHClientFor
	lineDeps, lineClient = deps, c
	return c
}

// Exchange performs one exchange over the line's TLCP record layer.
func (t lineTransport) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	var resp *dns.Msg
	var err error
	switch t.line {
	case config.ProtoHTTPTLCP:
		resp, err = t.c.ExecuteHTTPTLCP(ctx, q.Msg, q.Server)
	case config.ProtoJSONTLCP:
		resp, err = t.c.ExecuteJSONTLCP(ctx, q.Msg, q.Server)
	case config.ProtoDTLCP:
		resp, err = t.c.ExecuteDTLCP(ctx, q.Msg, q.Server)
	default:
		resp, err = t.c.ExecuteTLCP(ctx, q.Msg, q.Server)
	}
	return &transport.Response{Msg: resp, Protocol: t.line, Error: err}, err
}

func init() {
	for _, line := range []string{config.ProtoTLCP, config.ProtoHTTPTLCP, config.ProtoJSONTLCP, config.ProtoDTLCP} {
		transport.Register(line, func(deps *transport.Deps) (transport.Transport, error) {
			return lineTransport{c: clientFor(deps), line: line}, nil
		})
	}
}

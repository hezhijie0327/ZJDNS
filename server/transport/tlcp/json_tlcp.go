// The DNS-over-HTTPS JSON API upstream line over HTTP-on-TLCP
// (config.ProtoJSONTLCP): the same cached-client stack as
// ExecuteHTTPTLCP, with the Cloudflare-style JSON exchange (zdnsutil
// ExecuteJSONAPIRequest, shared with the json and json3 lines) in place
// of the wire GET.

package tlcp

import (
	"context"
	"errors"
	"net/http"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// ExecuteJSONTLCP performs one JSON API query over HTTP-on-TLCP.  Clients
// are cached per upstream key to amortize the TLCP handshake cost across
// queries, exactly like ExecuteHTTPTLCP.
func (c *Client) ExecuteJSONTLCP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}

	ep, err := c.dohEndpointFor(server)
	if err != nil {
		return nil, err
	}
	name := server.ServerName
	if name == "" {
		name = ep.url.Hostname()
	}
	httpClient := c.dohClientFor(ep.key, name, server)
	return zdnsutil.ExecuteJSONAPIRequest(ctx, msg, ep.url, httpClient, http.MethodGet, config.MimeTypeDNSJSON)
}

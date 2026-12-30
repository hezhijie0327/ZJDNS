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
	odohclient "zjdns/server/transport/odoh"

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

	ep, epErr := c.dohEndpointFor(server)
	if epErr != nil {
		return nil, epErr
	}
	name := server.ServerName
	if name == "" {
		name = ep.url.Hostname()
	}
	var resp *dns.Msg
	var err error
	for attempt := 0; ; attempt++ {
		httpClient := c.dohClientFor(ep.key, name, server)
		var attemptErr error
		resp, attemptErr = zdnsutil.ExecuteJSONAPIRequest(ctx, msg, ep.url, httpClient, http.MethodGet, config.MimeTypeDNSJSON)
		if attemptErr == nil {
			return resp, nil
		}
		// Every failed attempt joins the returned error — the caller sees
		// each attempt's cause, not just the last one's.
		err = errors.Join(err, attemptErr)
		// Transient transport failures retry with a rebuilt client — the
		// same policy the json and json3 lines get from doHTTPSWithRetry
		// and doH3WithRetry; decode-class answers and caller-side budgets
		// fail the exchange.  CompareAndDelete evicts only if the cached
		// client is still ours; the map's on-evict hook closes its idle
		// TLCP connections.
		if attempt >= config.DefaultSecureTransportRetries || !odohclient.ShouldRetryHTTP(attemptErr) {
			return nil, err
		}
		c.httpClient.CompareAndDelete(ep.key, httpClient)
	}
}

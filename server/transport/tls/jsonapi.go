// The DNS-over-HTTPS JSON API upstream lines (config.ProtoJSON over the
// eTLS https stack, config.ProtoJSON3 over HTTP/3): the same client stacks
// as ExecuteHTTPS / ExecuteHTTP3 — endpoint cache, connection pool, proxy,
// ClientHello fingerprint, certificate pins, retry — with the
// Cloudflare-style exchange (`GET {address}?name=…&type=…` plus `Accept:
// application/dns-json`, the JSON document decoded back into a *dns.Msg by
// zdnsutil.ExecuteJSONAPIRequest, shared with the json-tlcp line).

package tls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"github.com/quic-go/quic-go/http3"

	"codeberg.org/miekg/dns"
)

// ExecuteJSONAPI performs one DNS query against a JSON API endpoint over
// the eTLS https stack.  The response message carries the query's ID (the
// JSON document has none) and the document's flags and sections.
func (c *Client) ExecuteJSONAPI(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	ep, err := c.dohEndpointFor(server)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	return c.doHTTPSWithRetry(ctx, server, ep, func(client *http.Client) (*dns.Msg, error) {
		return zdnsutil.ExecuteJSONAPIRequest(ctx, msg, ep.url, client, http.MethodGet, config.MimeTypeDNSJSON)
	})
}

// ExecuteJSONAPIHTTP3 performs one DNS query against a JSON API endpoint
// over HTTP/3 — the same cached-transport, 0-RTT, retry-on-connection-
// failure stack as ExecuteHTTP3, with the JSON GET in place of the wire
// GET.
func (c *Client) ExecuteJSONAPIHTTP3(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	ep, err := c.dohEndpointFor(server)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	return c.doH3WithRetry(ctx, server, ep, func(client *http.Client) (*dns.Msg, error) {
		return zdnsutil.ExecuteJSONAPIRequest(ctx, msg, ep.url, client, http3.MethodGet0RTT, config.MimeTypeDNSJSON)
	})
}

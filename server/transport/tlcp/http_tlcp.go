package tlcp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// dohEndpoint is the immutable per-upstream request target: the parsed URL
// and the client-cache key are built once per UpstreamServer instead of once
// per query — the pointer key means reloads register fresh entries and the
// lookup is allocation-free on the query hot path (same shape as the tls
// package's endpoint cache).
type dohEndpoint struct {
	url *url.URL
	key string
}

// dohEndpointFor returns the cached endpoint for server, building it on
// first use.  Validation errors surface once per upstream, not per query.
func (c *Client) dohEndpointFor(server *config.UpstreamServer) (*dohEndpoint, error) {
	if ep, ok := c.dohEndpoints.Get(server); ok {
		return ep, nil
	}
	parsedURL, err := url.Parse(server.Address)
	if err != nil {
		return nil, fmt.Errorf("parse URL: %w", err)
	}
	// Reject scheme-less strings and plain http:// — the latter would send
	// the DNS query over plaintext HTTP (DialTLSContext is never invoked).
	if parsedURL.Scheme != "https" || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("upstream address %q must be an https URL with a host", server.Address)
	}
	if parsedURL.Port() == "" {
		// Hostname() strips IPv6 brackets — JoinHostPort on the raw Host
		// would double-bracket literals like [[2001:db8::1]]:9443.
		parsedURL.Host = net.JoinHostPort(parsedURL.Hostname(), config.DefaultHTTPTLCPPort)
	}
	var b strings.Builder
	b.Grow(len(parsedURL.String()) + len(server.ServerName) + len(server.Proxy) + 20)
	b.WriteString(parsedURL.String()) // normalized endpoint — default-port variants share one client
	b.WriteByte('|')
	b.WriteString(server.ServerName)
	b.WriteByte('|')
	b.WriteString(strconv.FormatBool(server.SkipTLSVerify))
	b.WriteByte('|')
	b.WriteString(server.Proxy)
	ep := &dohEndpoint{url: parsedURL, key: b.String()}
	c.dohEndpoints.Set(server, ep)
	return ep, nil
}

// ExecuteHTTPTLCP performs a DoH-over-TLCP query using a cached HTTP client
// whose DialTLSContext establishes TLCP connections. Clients are cached per
// upstream key to amortize the TLCP handshake cost across queries.
func (c *Client) ExecuteHTTPTLCP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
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
	return zdnsutil.ExecuteDoHRequest(ctx, msg, ep.url, httpClient, http.MethodGet)
}

// ODoHClientFor is the ODoH hop transport over TLCP (the newClient argument
// of tls.Client.ExecuteODoHWith): every client hop — target config
// discovery, direct POSTs, relay POSTs — is carried over TLCP with the DoH
// ALPN, clients cached per host, verification name, and proxy like
// ExecuteHTTPTLCP.
func (c *Client) ODoHClientFor(server *config.UpstreamServer) func(host, name string) *http.Client {
	suffix := "|" + strconv.FormatBool(server.SkipTLSVerify) + "|" + server.Proxy
	return func(host, name string) *http.Client {
		return c.dohClientFor(host+"|"+name+suffix, name, server)
	}
}

// dohClientFor returns the cached DoH-over-TLCP HTTP client for key (an
// upstream endpoint key, or an ODoH hop key), verifying the peer as name.
func (c *Client) dohClientFor(key, name string, server *config.UpstreamServer) *http.Client {
	var httpClient *http.Client
	var ok bool
	if c.httpClient != nil { // Close() never nils the map (client.go) — guarded for symmetry
		httpClient, ok = c.httpClient.Get(key)
	}
	if !ok {
		tlcpCfg := c.tlcpClientConfig(server).Clone()
		tlcpCfg.NextProtos = config.NextProtoHTTPTLCP
		tlcpCfg.ServerName = name
		proxyDialer := c.getProxy(server)

		transport := &http.Transport{
			MaxIdleConns:        config.DefaultMaxIdleConns,
			MaxIdleConnsPerHost: config.DefaultMaxIdleConnsPerHost,
			MaxConnsPerHost:     config.DefaultMaxIdleConnsPerHost,
			IdleConnTimeout:     config.DefaultHTTPIdleConnTimeout,
			DisableCompression:  true,
			// No ForceAttemptHTTP2: net/http only upgrades to h2 through a
			// *tls.Conn, and DialTLSContext returns a *tlcp.Conn, so this
			// transport is HTTP/1.1 keep-alive only — matching the
			// http/1.1-only NextProtoHTTPTLCP ALPN.
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return c.dialTLCPConn(ctx, addr, tlcpCfg, proxyDialer)
			},
		}
		httpClient = &http.Client{
			Timeout:   c.timeout,
			Transport: transport,
			// Never follow redirects: a 3xx would re-send the full DNS query
			// (or the sealed ODoH message) to an arbitrary host — query leak
			// + SSRF, and a redirect to http:// would bypass TLCP entirely.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		if c.httpClient != nil {
			// LoadOrStore: concurrent first-use misses must not overwrite
			// each other's client (the loser's transport would leak its
			// connection pool) — use the winner's client instead.
			if cached, ok := c.httpClient.LoadOrStore(key, httpClient); ok {
				httpClient = cached
			}
		}
	}
	return httpClient
}

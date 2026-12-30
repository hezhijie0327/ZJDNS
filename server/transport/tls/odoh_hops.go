// Hop transport builders the ODoH client (server/upstream/odoh) consumes:
// the tls package owns the record layers (eTLS client cache, HTTP/3
// transports, TLS configs) and exposes them as odoh.HopBuilder values the
// wiring injects — the odoh package defines the shape and never imports
// this one (consumer-side interfaces, project discipline).

package tls

import (
	"net/http"
	"zjdns/config"

	eTLS "gitlab.com/go-extension/tls"

	odohclient "zjdns/server/transport/odoh"
)

// ODoHTLSHops builds the eTLS hop transport for an odoh upstream: the cached
// DoH HTTP clients, keyed by host, verification name, and proxy.  invalidate
// drops a client whose connections went stale so the next newClient rebuilds
// it.
func (c *Client) ODoHTLSHops(server *config.UpstreamServer) odohclient.HopBuilder {
	return func(ep *odohclient.Endpoint) odohclient.Hop {
		return odohclient.Hop{
			NewClient: func(host, name string) *http.Client {
				return c.createDOHClient(host, name, server.SkipTLSVerify, server.Proxy, ep.ETLSCfg, tlsSessionKeySuffix(server))
			},
			Invalidate: func(host, name string, client *http.Client) {
				if c.dohTransports == nil || !c.dohTransports.CompareAndDelete(transportKey(host, name, server.SkipTLSVerify, server.Proxy)+tlsSessionKeySuffix(server), client) {
					return
				}
				if tr, ok := client.Transport.(*http.Transport); ok {
					tr.CloseIdleConnections()
				}
			},
			Retryable: shouldRetryHTTP,
		}
	}
}

// ODoHH3Hops carries the ODoH hops over QUIC (HTTP/3): the cached DoH3
// clients keyed by host, verification name, and proxy.  QUIC connection
// failures — idle timeout, stateless reset, 0-RTT rejection — are retried on
// a rebuilt client, as ExecuteHTTP3 does.
func (c *Client) ODoHH3Hops(server *config.UpstreamServer) odohclient.HopBuilder {
	tlsConfig := c.stdTLSConfig(server)
	key := func(host, name string) string {
		return "odoh:" + transportKey(host, name, server.SkipTLSVerify, server.Proxy) + tlsSessionKeySuffix(server)
	}
	return func(*odohclient.Endpoint) odohclient.Hop {
		return odohclient.Hop{
			NewClient: func(host, name string) *http.Client {
				tlsCfg := tlsConfig.Clone()
				tlsCfg.ServerName = name
				return c.createDOH3Client(key(host, name), host, server.Proxy, tlsCfg)
			},
			Invalidate: func(host, name string, client *http.Client) {
				if c.doh3Transports == nil || !c.doh3Transports.CompareAndDelete(key(host, name), client) {
					return
				}
				if t, ok := client.Transport.(*http3Transport); ok {
					_ = t.Close()
				}
			},
			Retryable: func(err error) bool { return isQUICRetryable(err) || shouldRetryHTTP(err) },
		}
	}
}

// ETLSClientConfig builds the base eTLS client config for an upstream
// (cipher suites, ALPN, proxy awareness) — the ODoH endpoint carries it for
// the TLS-family hop builder.
func (c *Client) ETLSClientConfig(server *config.UpstreamServer) *eTLS.Config {
	return c.eTLSClientConfig(server)
}

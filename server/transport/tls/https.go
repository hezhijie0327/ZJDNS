package tls

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	odohclient "zjdns/server/transport/odoh"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// ExecuteHTTPS performs a DNS-over-HTTPS query (HTTP/2), using cached
// transports with automatic retry on connection failure.
func (c *Client) ExecuteHTTPS(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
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
		return zdnsutil.ExecuteDoHRequest(ctx, msg, ep.url, client, http.MethodGet)
	})
}

// doHTTPSWithRetry runs one HTTPS attempt against the server's pooled client
// with the shared retry and eviction policy — ExecuteHTTPS (the RFC 8484
// exchange) and ExecuteJSONAPI (the JSON API exchange) share it.  Fresh
// (uncached) clients retry too: first-use failures (TLS handshake races,
// 0-RTT rejection) strike new transports exactly as cached ones —
// ExecuteHTTP3 applies the same policy.
func (c *Client) doHTTPSWithRetry(ctx context.Context, server *config.UpstreamServer, ep *dohEndpoint, attempt func(*http.Client) (*dns.Msg, error)) (*dns.Msg, error) {
	var client *http.Client
	if c.dohTransports != nil { // Close() never nils the map (tls/client.go) — guarded for symmetry
		client, _ = c.dohTransports.Get(ep.key)
	}
	if client == nil {
		client = c.createDOHClient(ep.url.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg, tlsSessionKeySuffix(server))
	}

	resp, err := attempt(client)
	if err == nil {
		return resp, nil
	}
	// lastAttemptErr tracks the most recent attempt's failure: the retry
	// predicate and the final eviction classify on IT, never on the joined
	// tree — an early transport failure followed by decode-class failures
	// must stop retrying and must not evict the healthy transport.
	lastAttemptErr := err

	// Fresh (uncached) clients retry too: first-use failures (TLS handshake
	// races, 0-RTT rejection) strike new transports exactly as cached ones —
	// ExecuteHTTP3 applies the same policy.  Every failed attempt joins the
	// returned error: the caller sees each attempt's cause, not just the
	// last one's.
	for i := 0; shouldRetryHTTP(lastAttemptErr) && i < config.DefaultSecureTransportRetries; i++ {
		// Atomic compare-and-delete: another goroutine may have replaced
		// the transport for this key — only evict if it is still ours (a
		// no-op for an uncached client).
		if c.dohTransports != nil && c.dohTransports.CompareAndDelete(ep.key, client) {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}

		client = c.createDOHClient(ep.url.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg, tlsSessionKeySuffix(server))
		resp, lastAttemptErr = attempt(client)
		if lastAttemptErr == nil {
			return resp, nil
		}
		err = errors.Join(err, lastAttemptErr)
	}

	// Evict the transport only on transport-level failures — the retry
	// predicate's class — never on decode-class answers or caller-side
	// timeouts and cancelled contexts; a healthy connection pool must
	// survive a slow or lying upstream (http3.go applies the same
	// distinction with its own predicate).  The classification reads the
	// LAST attempt's error: the joined tree's older branches must not evict
	// a transport whose own failures were decode-class.
	// err is non-nil here: both err==nil paths returned above.
	if shouldRetryHTTP(lastAttemptErr) && c.dohTransports != nil && c.dohTransports.CompareAndDelete(ep.key, client) {
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}

	return resp, err
}

// transportKey builds a cache key for transport-level connection pools
// (DoH, DoH3, DoT). The key combines host, server name, TLS verification
// setting, and optional proxy URL.
func transportKey(host, serverName string, skipVerify bool, proxyURL string) string {
	var b strings.Builder
	b.Grow(len(host) + len(serverName) + len(proxyURL) + 16)
	b.WriteString(host)
	b.WriteByte('|')
	b.WriteString(serverName)
	b.WriteByte('|')
	if skipVerify {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	if proxyURL != "" {
		b.WriteByte('|')
		b.WriteString(proxyURL)
	}
	return b.String()
}

// tlsSessionKeySuffix returns the key suffix covering every UpstreamServer
// setting that shapes the TLS session but is outside the transportKey tuple:
// the certificate-hash pins, the ClientHello fingerprint and the client
// identity.  Empty for the plain all-defaults upstream — the common case —
// so the hot path pays nothing.
func tlsSessionKeySuffix(server *config.UpstreamServer) string {
	if server == nil {
		return ""
	}
	var b strings.Builder
	for _, h := range server.CertHashes {
		b.WriteString("|pin:")
		b.WriteString(hex.EncodeToString(h))
	}
	if server.TLSFingerprint != "" {
		b.WriteString("|fp:")
		b.WriteString(server.TLSFingerprint)
	}
	if server.ClientCert != nil {
		b.WriteString("|cc:")
		b.WriteString(server.ClientCert.CertFile)
		b.WriteByte(',')
		b.WriteString(server.ClientCert.KeyFile)
	}
	return b.String()
}

// poolKeyFor returns the upstream's prebuilt pool/config key — the
// identity tuple plus the TLS-session suffix, built once per upstream
// instead of per query (the DoT/DoQ/DTLS pool lookups key on it).
func (c *Client) poolKeyFor(server *config.UpstreamServer) string {
	if k, ok := c.poolKeys.Get(server); ok {
		return k
	}
	k := transportKey(server.Address, server.ServerName, server.SkipTLSVerify, server.Proxy) + tlsSessionKeySuffix(server)
	c.poolKeys.Set(server, k)
	return k
}

// shouldRetryHTTP checks whether an HTTP/2 error warrants recreating the
// client and retrying — the shared policy lives with the ODoH hop transports
// (odoh.ShouldRetryHTTP), which this package also feeds as the TLS-family
// retryable predicate.
func shouldRetryHTTP(err error) bool {
	return odohclient.ShouldRetryHTTP(err)
}

func (c *Client) createDOHClient(host, serverName string, skipVerify bool, proxyURL string, tlsConfig *eTLS.Config, keySuffix string) *http.Client {
	// Extract the transport once — used in both non-cached and cached paths.
	tr, ok := c.dohClient.Transport.(*http.Transport)
	if !ok {
		return &http.Client{
			Timeout:   c.dohClient.Timeout,
			Transport: &http.Transport{},
			// Never follow redirects — same policy as the full client below.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	transport := tr.Clone()
	tlsCfg := tlsConfig.Clone()
	tlsCfg.NextProtos = config.NextProtoDOH
	tlsCfg.ServerName = serverName

	if proxyURL != "" {
		proxyDialer := c.getProxy(&config.UpstreamServer{Proxy: proxyURL})
		if proxyDialer != nil {
			transport.DialContext = proxyDialer.DialContext
		} else if log.IsDebug() {
			// The proxy could not be constructed (invalid URL etc.): dialing
			// without it would silently bypass the configured proxy — a DNS
			// privacy/egress change. getProxy has already logged the reason
			// once; mark the downgrade here at Debug.
			log.Debugf("DOH: proxy %s unavailable — %s transport will dial directly", proxyURL, serverName)
		}
	} else {
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := hostresolve.Default.DialContext(ctx, network, addr, &net.Dialer{})
			if err != nil {
				return nil, err
			}
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
			}
			return conn, nil
		}
	}

	// net/http hands TLS to the transport via DialTLSContext: dial with the
	// (optionally proxied) DialContext, run the eTLS handshake, and return a
	// conn whose ConnectionState is stdlib-compatible — with
	// ForceAttemptHTTP2 on the base transport, an ALPN h2 conn is upgraded
	// to HTTP/2 by net/http itself.
	dial := transport.DialContext
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tc := eTLS.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tc.Compatible(), nil
	}

	if c.dohTransports == nil {
		return &http.Client{
			Timeout:   c.dohClient.Timeout,
			Transport: transport,
			// Never follow redirects — same policy as the cached client below.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	key := transportKey(host, serverName, skipVerify, proxyURL) + keySuffix
	if client, ok := c.dohTransports.Get(key); ok {
		return client
	}

	client := &http.Client{
		Timeout:   c.dohClient.Timeout,
		Transport: transport,
		// Never follow redirects: a 3xx would re-send the full DNS query
		// (dns= URL) to an arbitrary host — query leak + SSRF, and a
		// redirect to http:// would bypass the eTLS transport entirely
		// (DialTLSContext is never invoked for plain http).
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	actual, loaded := c.dohTransports.LoadOrStore(key, client)
	if loaded {
		transport.CloseIdleConnections()
		return actual
	}
	return client
}

// Package tls implements outbound DNS queries over encrypted transports: DoT,
// DoQ, DoH, DoH3, and DTLS.
package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/proxy"
	ztransport "zjdns/server/transport"
	"zjdns/server/transport/pool"

	"github.com/quic-go/quic-go"
	eTLS "gitlab.com/go-extension/tls"
)

// Client executes DNS queries over encrypted transports: DoT, DoQ, DoH, DoH3,
// and DTLS.
type Client struct {
	dohClient  *http.Client
	doh3Client *http.Client

	dotPool  *pool.ConnPool
	quicPool *pool.QUIC
	dtlsPool *pool.ConnPool

	sessionCache eTLS.ClientSessionCache

	quicSessionCache tls.ClientSessionCache
	dtlsSessions     *lrumap.DTLSSessionStore

	quicConfigs *lrumap.Map[string, *quic.Config]

	dohTransports  *lrumap.Map[string, *http.Client]
	doh3Transports *lrumap.Map[string, *http.Client]

	// dohEndpoints caches the per-upstream request target (parsed URL,
	// transport key, base TLS configs) keyed by *UpstreamServer identity —
	// see dohEndpoint.
	dohEndpoints *lrumap.Map[*config.UpstreamServer, *dohEndpoint]

	// clientCerts caches the loaded outbound-mTLS client identity per
	// upstream — see clientCert.
	clientCerts *lrumap.Map[*config.UpstreamServer, *clientCertPair]

	// poolKeys caches the prebuilt pool/config key per upstream identity —
	// the same string every query used to rebuild (transportKey + the TLS
	// session suffix) on the DoT/DoQ/DTLS hot paths.
	poolKeys *lrumap.Map[*config.UpstreamServer, string]

	getProxy func(*config.UpstreamServer) proxy.Dialer

	ktlsTX  bool
	ktlsRX  bool
	timeout time.Duration
}

// clientCertPair holds one upstream's loaded outbound-mTLS identity in the
// two wire forms this package needs: the eTLS certificate (DoT, DoH, the
// ODoH TLS hop) and the standard certificate (DoQ, DoH3, DTLS).
type clientCertPair struct {
	etls   eTLS.Certificate
	std    tls.Certificate
	failed bool // load error already warned — the config files are static, stop re-reading them per dial
}

// New creates a Client for encrypted DNS transports.
func New(
	dohClient *http.Client,
	doh3Client *http.Client,
	dotPool *pool.ConnPool,
	quicPool *pool.QUIC,
	sessionCache eTLS.ClientSessionCache,
	quicSessionCache tls.ClientSessionCache,
	dtlsSessions *lrumap.DTLSSessionStore,
	getProxy func(*config.UpstreamServer) proxy.Dialer,
	timeout time.Duration,
) *Client {
	c := &Client{
		dohClient:        dohClient,
		doh3Client:       doh3Client,
		dotPool:          dotPool,
		quicPool:         quicPool,
		dtlsPool:         pool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns),
		sessionCache:     sessionCache,
		quicSessionCache: quicSessionCache,
		dtlsSessions:     dtlsSessions,
		quicConfigs:      lrumap.New[string, *quic.Config](config.DefaultQUICConfigCacheSize),
		dohTransports:    lrumap.New[string, *http.Client](config.DefaultTransportMax * 2),
		doh3Transports:   lrumap.New[string, *http.Client](config.DefaultTransportMax),
		dohEndpoints:     lrumap.New[*config.UpstreamServer, *dohEndpoint](config.DefaultTransportMax * 2),
		clientCerts:      lrumap.New[*config.UpstreamServer, *clientCertPair](config.DefaultTransportMax * 2),
		poolKeys:         lrumap.New[*config.UpstreamServer, string](config.DefaultTransportMax * 2),
		getProxy:         getProxy,
		timeout:          timeout,
	}
	c.dohTransports.SetOnEvict(func(_ string, client *http.Client) {
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	})
	c.doh3Transports.SetOnEvict(func(_ string, client *http.Client) {
		if t, ok := client.Transport.(*http3Transport); ok {
			_ = t.Close()
		}
	})
	return c
}

// SetKTLS configures kernel TLS offload for upstream DoT/DoH connections.
func (c *Client) SetKTLS(tx, rx bool) {
	c.ktlsTX = tx
	c.ktlsRX = rx
}

// ReapDead drops dead connections from the DoT, DTLS and DoQ pools.  Called
// periodically by the server.
func (c *Client) ReapDead() {
	if c == nil {
		return
	}
	if c.dotPool != nil {
		c.dotPool.ReapDead()
	}
	if c.dtlsPool != nil {
		c.dtlsPool.ReapDead()
	}
	if c.quicPool != nil {
		c.quicPool.ReapDead()
	}
}

// Close shuts down all pooled connections and transports owned by this client.
func (c *Client) Close() {
	if c == nil {
		return
	}

	// Note: the LRU maps are intentionally NOT nil'd here — in-flight
	// queries read them (guarded by nil checks at the call sites), and a
	// nil write would race those reads. The maps die with the Client.
	if c.dohTransports != nil {
		c.dohTransports.Range(func(key string, client *http.Client) bool {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			return true
		})
	}
	if c.doh3Transports != nil {
		c.doh3Transports.Range(func(key string, client *http.Client) bool {
			if t, ok := client.Transport.(*http3Transport); ok {
				_ = t.Close()
			}
			return true
		})
	}

	if c.dotPool != nil {
		c.dotPool.Shutdown()
	}
	if c.quicPool != nil {
		c.quicPool.Shutdown()
	}
	if c.dtlsPool != nil {
		c.dtlsPool.Shutdown()
	}
}

// clientCert loads (once per upstream, cached by identity) the configured
// outbound-mTLS client identity (RFC 8446 §4.3.2/§4.4.2 — the upstream
// requests a certificate; the cert_file/key_file pair was validated at
// config load).  nil when the upstream carries no client_cert block.
func (c *Client) clientCert(server *config.UpstreamServer) *clientCertPair {
	if server.ClientCert == nil || server.ClientCert.CertFile == "" || server.ClientCert.KeyFile == "" {
		return nil
	}
	if c.clientCerts == nil {
		// Zero-value Client (a few tests build one directly): load without
		// the cache rather than panic on the nil map.
		pair := &clientCertPair{}
		if err := c.loadClientCertInto(server, pair); err != nil {
			pair.failed = true
		}
		return pair
	}
	if pair, ok := c.clientCerts.Get(server); ok {
		return pair
	}
	pair := &clientCertPair{}
	if err := c.loadClientCertInto(server, pair); err != nil {
		pair.failed = true
		log.Warnf("TLS: client certificate load failed for %s: %v — continuing without one", server.Address, err)
	}
	c.clientCerts.Set(server, pair)
	return pair
}

// loadClientCertInto loads the cert_file/key_file pair into pair's two wire
// forms.  The error is a load failure (unreadable or unparsable files) — the
// caller marks the pair failed and continues without a certificate.
func (c *Client) loadClientCertInto(server *config.UpstreamServer, pair *clientCertPair) error {
	eCert, err := eTLS.LoadX509KeyPair(server.ClientCert.CertFile, server.ClientCert.KeyFile)
	if err != nil {
		return err
	}
	pair.etls = eCert
	pair.std = tls.Certificate{
		Certificate:                 eCert.Certificate,
		PrivateKey:                  eCert.PrivateKey,
		OCSPStaple:                  eCert.OCSPStaple,
		SignedCertificateTimestamps: eCert.SignedCertificateTimestamps,
		Leaf:                        eCert.Leaf,
	}
	return nil
}

// eTLSClientConfig builds a go-extension/tls Config with kernel TLS offload
// (KTLS) for TCP-based upstream protocols (DoT, DoH): the upstream's
// ClientHello profile (fingerprintConfig) under this upstream's identity,
// certificate pins and session cache.
func (c *Client) eTLSClientConfig(server *config.UpstreamServer) *eTLS.Config {
	certPins, pinName := server.CertHashes, ztransport.StampPinnedName(server)
	profile := server.TLSFingerprintPolicy()
	cfg := fingerprintConfig(profile)
	cfg.KernelOptions = ktls.Options(c.ktlsTX, c.ktlsRX)
	cfg.InsecureSkipVerify = server.SkipTLSVerify
	cfg.MinVersion = eTLS.VersionTLS12
	cfg.ServerName = server.ServerName
	cfg.ClientSessionCache = c.sessionCache
	// Outbound mTLS (RFC 8446 §4.3.2/§4.4.2): present the configured
	// identity when the upstream requests one.  The certificate rides the
	// post-ClientHello flight, so the ClientHello profile is unchanged.
	if pair := c.clientCert(server); pair != nil && !pair.failed {
		cfg.Certificates = []eTLS.Certificate{pair.etls}
	}
	cfg.VerifyConnection = func(cs eTLS.ConnectionState) error {
		// Stamp certificate pins (draft-denis-dns-stamps §6.2.1) after the
		// normal chain validation, also with skip_tls_verify.  Gated on the
		// pinned name: the pins belong to the target, so an ODoH relay hop
		// (verified as its own hostname) never inherits them.
		if len(certPins) > 0 && cs.ServerName == pinName {
			if err := ztransport.VerifyCertPins(cs.PeerCertificates, func(cert *x509.Certificate) []byte { return cert.Raw }, certPins); err != nil {
				log.Warnf("TLS: certificate pin verification failed for %s: %v", server.Address, err)
				return err
			}
		}
		if log.IsDebug() {
			zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
				Role:       "UPSTREAM",
				Direction:  "negotiated for",
				RemoteAddr: server.Address,
				Version:    cs.Version,
				Cipher:     eTLS.CipherSuiteName(cs.CipherSuite),
				Group:      cs.CurveID.String(),
				Profile:    profile,
			})
		}
		return nil
	}
	return cfg
}

// stdTLSConfig builds a standard crypto/tls Config for QUIC-based upstream
// protocols (DoQ, DoH3). KTLS does not apply to QUIC.
func (c *Client) stdTLSConfig(server *config.UpstreamServer) *tls.Config {
	certPins, pinName := server.CertHashes, ztransport.StampPinnedName(server)
	cfg := &tls.Config{
		CurvePreferences:   []tls.CurveID{},
		InsecureSkipVerify: server.SkipTLSVerify, //nolint:gosec // G402: user-configured TLS verification
		MinVersion:         tls.VersionTLS12,
		ServerName:         server.ServerName,
		ClientSessionCache: c.quicSessionCache,
		VerifyConnection: func(cs tls.ConnectionState) error {
			// Stamp certificate pins (draft-denis-dns-stamps §6.2.1) — same
			// gate as eTLSClientConfig (the ODoH H3 relay hop never inherits
			// the target's pins).
			if len(certPins) > 0 && cs.ServerName == pinName {
				if err := ztransport.VerifyCertPins(cs.PeerCertificates, func(cert *x509.Certificate) []byte { return cert.Raw }, certPins); err != nil {
					log.Warnf("TLS: certificate pin verification failed for %s: %v", server.Address, err)
					return err
				}
			}
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "UPSTREAM",
					Direction:  "negotiated for",
					RemoteAddr: server.Address,
					Version:    cs.Version,
					Cipher:     tls.CipherSuiteName(cs.CipherSuite),
					Group:      cs.CurveID.String(),
					Resumed:    cs.DidResume,
				})
			}
			return nil
		},
	}
	// Outbound mTLS (RFC 8446 §4.3.2/§4.4.2) for the QUIC lines.
	if pair := c.clientCert(server); pair != nil && !pair.failed {
		cfg.Certificates = []tls.Certificate{pair.std}
	}
	return cfg
}

// getQUICConfig returns a cached QUIC config for the given upstream key.
// The cache is an LRU map bounded at DefaultQUICConfigCacheSize (128 entries).
func (c *Client) getQUICConfig(key string, skipVerify bool) *quic.Config {
	if cfg, ok := c.quicConfigs.Get(key); ok {
		return cfg
	}
	cfg := &quic.Config{
		MaxIdleTimeout:        config.DefaultQUICClientIdleTimeout,
		MaxIncomingStreams:    config.DefaultMaxIncomingStreams,
		MaxIncomingUniStreams: config.DefaultMaxIncomingStreams,
		EnableDatagrams:       true,
		Allow0RTT:             !skipVerify,
		KeepAlivePeriod:       config.DefaultQUICKeepAlive,
		TokenStore:            quic.NewLRUTokenStore(config.DefaultTokenStoreCapacity, config.DefaultTokenStoreMaxEntries),
	}
	// LoadOrStore: concurrent misses would otherwise build one config (and
	// TokenStore) each and overwrite — the loser's 0-RTT token store then
	// splits from the cached one and resetQUICConfig can never heal it.
	if actual, loaded := c.quicConfigs.LoadOrStore(key, cfg); loaded {
		return actual
	}
	return cfg
}

// resetQUICConfig recreates the TokenStore for the given upstream key on
// 0-RTT rejection.
func (c *Client) resetQUICConfig(key string) {
	cfg, ok := c.quicConfigs.Get(key)
	if !ok {
		return
	}
	cfg = cfg.Clone()
	cfg.TokenStore = quic.NewLRUTokenStore(config.DefaultTokenStoreCapacity, config.DefaultTokenStoreMaxEntries)
	c.quicConfigs.Set(key, cfg)
}

// WarmUpTLS pre-establishes a pipelined DoT connection.
func (c *Client) WarmUpTLS(ctx context.Context, server *config.UpstreamServer) {
	key := c.poolKeyFor(server)
	proxyDialer := c.getProxy(server)
	dotConfig := c.eTLSClientConfig(server).Clone()
	dotConfig.NextProtos = config.NextProtoDOT
	if c.dotPool != nil {
		if err := c.dotPool.WarmUp(ctx, key, server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
			return c.dialTLSConn(dialCtx, addr, dotConfig, proxyDialer)
		}); err != nil {
			log.Debugf("UPSTREAM: pre-warm DoT to %s: %v", server.Address, err)
			return
		}
		log.Debugf("UPSTREAM: pre-warmed DoT connection to %s", server.Address)
	}
}

// WarmUpQUIC pre-establishes a QUIC connection for DoQ.
func (c *Client) WarmUpQUIC(ctx context.Context, server *config.UpstreamServer) {
	// Identity-keyed pool/config keys (address|serverName|skipVerify|proxy):
	// two upstreams sharing an address must not share a pooled connection or
	// 0-RTT token store across trust boundaries.
	poolKey := c.poolKeyFor(server)
	configKey := "doq:" + poolKey
	proxyDialer := c.getProxy(server)
	dialTLS := c.stdTLSConfig(server).Clone()
	dialTLS.NextProtos = config.NextProtoDOQ
	if c.quicPool != nil {
		if err := c.quicPool.WarmUp(ctx, poolKey, func(dialCtx context.Context, _ string) (*quic.Conn, error) {
			timeoutCtx, cancel := context.WithTimeout(dialCtx, config.DefaultDNSQueryTimeout)
			defer cancel()
			if proxyDialer != nil {
				pconn, err := proxyDialer.ListenPacket(timeoutCtx)
				if err != nil {
					return nil, fmt.Errorf("proxy ListenPacket: %w", err)
				}
				remoteAddr, err := net.ResolveUDPAddr("udp", server.Address)
				if err != nil {
					_ = pconn.Close()
					return nil, fmt.Errorf("resolve %s: %w", server.Address, err)
				}
				conn, err := quic.Dial(timeoutCtx, pconn, remoteAddr, dialTLS, c.getQUICConfig(configKey, dialTLS.InsecureSkipVerify))
				if err != nil {
					// quic-go does not take ownership of a caller-provided
					// PacketConn on a failed dial — do not leak the UDP socket.
					_ = pconn.Close()
					return conn, err
				}
				// quic-go never closes a caller-provided PacketConn —
				// the SOCKS5 UDP relay (2 fds + monitor goroutine) leaks
				// on every connection teardown otherwise (same hook as
				// ExecuteQUIC).
				done := conn.Context().Done()
				go func() {
					defer zdnsutil.HandlePanic("QUIC proxy relay release")
					<-done
					_ = pconn.Close()
				}()
				return conn, err
			}
			return quic.DialAddrEarly(timeoutCtx, server.Address, dialTLS, c.getQUICConfig(configKey, dialTLS.InsecureSkipVerify))
		}); err != nil {
			log.Debugf("UPSTREAM: pre-warm DoQ to %s: %v", server.Address, err)
			return
		}
		log.Debugf("UPSTREAM: pre-warmed DoQ connection to %s", server.Address)
	}
}

// WarmUpHTTPS pre-creates a DoH transport.  The ctx parameter is unused
// (HTTP transports dial lazily — nothing to pre-establish) but kept for
// signature consistency with the other WarmUp* methods, which the warmup
// dispatcher calls uniformly.
func (c *Client) WarmUpHTTPS(_ context.Context, server *config.UpstreamServer) {
	ep, err := c.dohEndpointFor(server)
	if err != nil {
		log.Debugf("UPSTREAM: pre-warm DoH parse %s: %v", server.Address, err)
		return
	}
	c.createDOHClient(ep.url.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg, tlsSessionKeySuffix(server))
	log.Debugf("UPSTREAM: pre-warmed DoH transport for %s (key=%s)", server.Address, ep.key)
}

// WarmUpHTTP3 pre-creates a DoH3 transport.  The ctx parameter is unused
// (HTTP/3 transports dial lazily) but kept for signature consistency with
// the other WarmUp* methods (see WarmUpHTTPS).
func (c *Client) WarmUpHTTP3(_ context.Context, server *config.UpstreamServer) {
	ep, err := c.dohEndpointFor(server)
	if err != nil {
		log.Debugf("UPSTREAM: pre-warm DoH3 parse %s: %v", server.Address, err)
		return
	}
	c.createDOH3Client(ep.key, ep.url.Host, server.Proxy, ep.stdTLSCfg)
	log.Debugf("UPSTREAM: pre-warmed DoH3 transport for %s (key=%s)", server.Address, ep.key)
}

// Package tlcp implements outbound DNS queries over TLCP and DTLCP (Chinese
// national cryptographic standards GM/T 0024-2014 and GM/T 0128-2023).
package tlcp

import (
	"errors"
	"net/http"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/proxy"
	ztransport "zjdns/server/transport"
	connpool "zjdns/server/transport/pool"

	"gitee.com/Trisia/gotlcp/dtlcp"
	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/smx509"
)

// Client executes DNS queries over TLCP and DTLCP transports.
type Client struct {
	getProxy     func(*config.UpstreamServer) proxy.Dialer
	timeout      time.Duration
	tlcpSessions tlcp.SessionCache
	dtlcpSession dtlcp.SessionCache
	httpClient   *lrumap.Map[string, *http.Client] // cached DoH-over-TLCP clients by key
	// dohEndpoints caches the parsed request URL + client-cache key per
	// UpstreamServer — built once per upstream instead of once per query.
	dohEndpoints *lrumap.Map[*config.UpstreamServer, *dohEndpoint]

	// clientCerts caches the loaded outbound-mTLS dual client identity per
	// upstream — see clientCert.
	clientCerts *lrumap.Map[*config.UpstreamServer, *clientCertPair]

	// poolKeys caches the prebuilt pool key per upstream identity — the
	// same string every query used to rebuild (tlcpPoolKey) on the TLCP and
	// DTLCP pool-lookup hot paths (the tls package carries the same cache).
	poolKeys *lrumap.Map[*config.UpstreamServer, string]

	// tlcpPool multiplexes pipelined TLCP connections per upstream (RFC 7766)
	// so a batch of N queries shares handshakes instead of dialing N
	// connections.  nil in tests.
	tlcpPool *connpool.ConnPool

	// dtlcpPool multiplexes pipelined DTLCP connections per upstream, same
	// shape as tlcpPool (DTLCP is the datagram variant of TLCP).
	dtlcpPool *connpool.ConnPool
}

// clientCertPair holds one upstream's loaded outbound-mTLS dual identity in
// the two wire forms this package needs: gotlcp's certificates for TLCP and
// the dtlcp fork's for DTLCP (the GB/T 38636 §6.4.5.7 client certificate is
// the sign/enc pair — gotlcp demands both halves on a mutual handshake).
type clientCertPair struct {
	tlcpCerts  []tlcp.Certificate
	dtlcpCerts []dtlcp.Certificate

	failed bool // load error already warned — the config files are static, stop re-reading them per dial
}

// New creates a Client for TLCP and DTLCP DNS queries.
func New(getProxy func(*config.UpstreamServer) proxy.Dialer, timeout time.Duration) *Client {
	c := &Client{
		getProxy:     getProxy,
		timeout:      timeout,
		tlcpSessions: tlcp.NewLRUSessionCache(config.DefaultTLCPSessionCacheSize),
		dtlcpSession: dtlcp.NewLRUSessionCache(config.DefaultDTLCPSessionCacheSize),
		httpClient:   lrumap.New[string, *http.Client](config.DefaultHTTPTLCPClientMax * 2),
		dohEndpoints: lrumap.New[*config.UpstreamServer, *dohEndpoint](config.DefaultHTTPTLCPClientMax * 2),
		clientCerts:  lrumap.New[*config.UpstreamServer, *clientCertPair](config.DefaultHTTPTLCPClientMax * 2),
		poolKeys:     lrumap.New[*config.UpstreamServer, string](config.DefaultHTTPTLCPClientMax * 2),
		tlcpPool:     connpool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns),
		dtlcpPool:    connpool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns),
	}
	c.httpClient.SetOnEvict(func(_ string, client *http.Client) {
		client.CloseIdleConnections()
	})
	return c
}

// Close shuts down all cached DoH-over-TLCP HTTP clients and the TLCP
// connection pool. Idempotent.  The LRU map is intentionally NOT nil'd:
// in-flight queries read it (with nil guards at the call sites) and a nil
// write would race those reads.
func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.httpClient != nil {
		c.httpClient.Range(func(_ string, client *http.Client) bool {
			client.CloseIdleConnections()
			return true
		})
	}
	if c.tlcpPool != nil {
		c.tlcpPool.Shutdown()
	}
	if c.dtlcpPool != nil {
		c.dtlcpPool.Shutdown()
	}
}

// ReapDead drops dead connections from the TLCP and DTLCP pools.  Called
// periodically by the server.
func (c *Client) ReapDead() {
	if c == nil {
		return
	}
	if c.tlcpPool != nil {
		c.tlcpPool.ReapDead()
	}
	if c.dtlcpPool != nil {
		c.dtlcpPool.ReapDead()
	}
}

// clientCert loads (once per upstream, cached by identity) the configured
// outbound-mTLS client identity (GB/T 38636-2020 §6.4.5.5 — the upstream
// requests the dual certificate; the sign/enc file pairs were validated at
// config load).  nil when the upstream carries no client_cert block.
func (c *Client) clientCert(server *config.UpstreamServer) *clientCertPair {
	cc := server.ClientCert
	if cc == nil || cc.SignCertFile == "" || cc.SignKeyFile == "" || cc.EncCertFile == "" || cc.EncKeyFile == "" {
		return nil
	}
	if pair, ok := c.clientCerts.Get(server); ok {
		return pair
	}
	pair := &clientCertPair{}
	if c.clientCerts != nil {
		if err := c.loadClientCertInto(server, pair); err != nil {
			pair.failed = true
			log.Warnf("TLCP: client certificate load failed for %s: %v — continuing without one", server.Address, err)
		}
		c.clientCerts.Set(server, pair)
		return pair
	}
	// Zero-value Client (a few tests build one directly): load without the
	// cache rather than panic on the nil map.
	if err := c.loadClientCertInto(server, pair); err != nil {
		return nil
	}
	return pair
}

// loadClientCertInto loads the sign/enc file pairs into pair's two wire
// forms.  The error is a load failure (unreadable or unparsable files) — the
// caller marks the pair failed and continues without a certificate.
func (c *Client) loadClientCertInto(server *config.UpstreamServer, pair *clientCertPair) error {
	cc := server.ClientCert
	signTlcp, errSign := tlcp.LoadX509KeyPair(cc.SignCertFile, cc.SignKeyFile)
	encTlcp, errEnc := tlcp.LoadX509KeyPair(cc.EncCertFile, cc.EncKeyFile)
	signDt, errSignDt := dtlcp.LoadX509KeyPair(cc.SignCertFile, cc.SignKeyFile)
	encDt, errEncDt := dtlcp.LoadX509KeyPair(cc.EncCertFile, cc.EncKeyFile)
	if err := errors.Join(errSign, errEnc, errSignDt, errEncDt); err != nil {
		return err
	}
	pair.tlcpCerts = []tlcp.Certificate{signTlcp, encTlcp}
	pair.dtlcpCerts = []dtlcp.Certificate{signDt, encDt}
	return nil
}

// tlcpClientConfig builds a gotlcp/tlcp Config for upstream TLCP connections.
//
// NOTE: this project has no per-upstream SM2 CA-file config, so verification
// relies on the system trust pool. With InsecureSkipVerify=false (the strict
// privacy-profile default), the server certificate must chain to a CA in the
// system pool; otherwise skip_tls_verify=true is required.
func (c *Client) tlcpClientConfig(server *config.UpstreamServer) *tlcp.Config {
	addr := server.Address // capture for the VerifyConnection closure
	certPins, pinName := server.CertHashes, ztransport.StampPinnedName(server)
	rootCAs := smx509.NewCertPool()
	if pool, err := smx509.SystemCertPool(); err == nil {
		rootCAs = pool
	}
	cfg := &tlcp.Config{
		CipherSuites:       []uint16{tlcp.ECC_SM4_GCM_SM3, tlcp.ECC_SM4_CBC_SM3},
		CurvePreferences:   []tlcp.CurveID{tlcp.CurveSM2},
		InsecureSkipVerify: server.SkipTLSVerify,
		ServerName:         server.ServerName,
		RootCAs:            rootCAs,
		SessionCache:       c.tlcpSessions,
		VerifyConnection: func(cs tlcp.ConnectionState) error {
			// Stamp certificate pins (draft-denis-dns-stamps §6.2.1) after the
			// normal chain validation, also with skip_tls_verify.  Gated on the
			// pinned name: the pins belong to the target, so an ODoH relay hop
			// (verified as its own hostname) never inherits them.
			if len(certPins) > 0 && cs.ServerName == pinName {
				if err := ztransport.VerifyCertPins(cs.PeerCertificates, func(cert *smx509.Certificate) []byte { return cert.Raw }, certPins); err != nil {
					log.Warnf("TLS: certificate pin verification failed for %s: %v", addr, err)
					return err
				}
			}
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "UPSTREAM",
					Direction:  "negotiated for",
					RemoteAddr: addr,
					Version:    cs.Version,
					Cipher:     tlcp.CipherSuiteName(cs.CipherSuite),
					Group:      "SM2",
					Resumed:    cs.DidResume,
					ALPN:       cs.NegotiatedProtocol,
				})
			}
			// Beyond the stamp pins, logging-only. DoT ALPN enforcement
			// lives in exchangeOverTLCP (it must not run here — the
			// DoH-over-TLCP path negotiates a different ALPN).
			return nil
		},
	}
	// Outbound mTLS (GB/T 38636 §6.4.5.5): present the configured dual
	// identity when the upstream requests one.
	if pair := c.clientCert(server); pair != nil && !pair.failed {
		cfg.Certificates = pair.tlcpCerts
	}
	return cfg
}

// dtlcpClientConfig builds a dtlcp.Config for upstream DTLCP connections.
// Mirrors tlcpClientConfig: ServerName and the SM2 curve preference are
// required for verified handshakes against the server-side listener.
func (c *Client) dtlcpClientConfig(server *config.UpstreamServer) *dtlcp.Config {
	addr := server.Address // capture for the VerifyConnection closure
	certPins, pinName := server.CertHashes, ztransport.StampPinnedName(server)
	rootCAs := smx509.NewCertPool()
	if pool, err := smx509.SystemCertPool(); err == nil {
		rootCAs = pool
	}
	cfg := &dtlcp.Config{
		InsecureSkipVerify: server.SkipTLSVerify,
		ServerName:         server.ServerName,
		CipherSuites:       []uint16{dtlcp.ECC_SM4_GCM_SM3, dtlcp.ECC_SM4_CBC_SM3},
		CurvePreferences:   []dtlcp.CurveID{dtlcp.CurveSM2},
		RootCAs:            rootCAs,
		SessionCache:       c.dtlcpSession,
		VerifyConnection: func(cs dtlcp.ConnectionState) error {
			// Stamp certificate pins (draft-denis-dns-stamps §6.2.1) — same
			// gate as tlcpClientConfig.
			if len(certPins) > 0 && cs.ServerName == pinName {
				if err := ztransport.VerifyCertPins(cs.PeerCertificates, func(cert *smx509.Certificate) []byte { return cert.Raw }, certPins); err != nil {
					log.Warnf("TLS: certificate pin verification failed for %s: %v", addr, err)
					return err
				}
			}
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "UPSTREAM",
					Direction:  "DTLCP negotiated for",
					RemoteAddr: addr,
					Version:    cs.Version,
					Cipher:     dtlcp.CipherSuiteName(cs.CipherSuite),
					Group:      "SM2",
					Resumed:    cs.DidResume,
					ALPN:       cs.NegotiatedProtocol,
				})
			}
			// Beyond the stamp pins, logging-only.
			return nil
		},
	}
	// Outbound mTLS (GB/T 38636 §6.4.5.5): present the configured dual
	// identity when the upstream requests one.
	if pair := c.clientCert(server); pair != nil && !pair.failed {
		cfg.Certificates = pair.dtlcpCerts
	}
	return cfg
}

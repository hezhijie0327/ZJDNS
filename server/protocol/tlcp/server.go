// Package tlcp provides a TLCP (Chinese national cryptography SSL, GB/T 38636-2020) server listener
// supporting DoT and DoH over TLCP.
package tlcp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"gitee.com/Trisia/gotlcp/dtlcp"
	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/smx509"
	"golang.org/x/sync/errgroup"
)

// Server manages TLCP-based secure DNS protocol listeners and their lifecycle.
type Server struct {
	// Skip standalone listeners when the shared-port mux owns the bind —
	// construction parameters decided by the assembly from the port
	// topology (a standalone bind on a mux-owned port would fail with
	// EADDRINUSE and the returned error tears down the whole server
	// errgroup, silently killing every plain-TCP connection).
	skipDOT   bool
	skipDOH   bool
	skipDTLCP bool

	dotPort     string
	dohPort     string
	dohEndpoint string
	// dohHTTP is the HTTP-over-TLCP DoH handler: serveDOH, optionally
	// wrapped through UseDOH (ODoH sharing the port).
	dohHTTP   http.Handler
	dtlcpPort string
	// domain is the certificate domain used to extract "{name}.{domain}"
	// SNI client names; empty disables SNI extraction.
	domain  string
	handler edns.DNSHandler
	// trustedProxies gates proxy-header client-IP extraction on the HTTP
	// listener (HTTPTLCP): CF-Connecting-IP / X-Forwarded-For are honoured
	// only when the socket peer falls inside one of these networks.  Set
	// once via SetTrustedProxies before Start; nil keeps the socket address.
	trustedProxies []*net.IPNet
	tlcpConfig     *tlcp.Config
	dtlcpConfig    *dtlcp.Config
	ctx            context.Context
	cancel         context.CancelCauseFunc
	// listenerMu protects the listener/server slices below. Start's start*
	// functions append under it and Shutdown snapshots under it; the signal
	// handler is armed before Start, so a signal during listener startup
	// runs Shutdown concurrently with the appends.
	listenerMu     sync.Mutex
	dotListeners   []net.Listener
	dotConns       map[net.Conn]struct{} // active TLCP DoT conns — woken on Shutdown
	dohListeners   []net.Listener
	dohServers     []*http.Server
	dtlcpListeners []*dtlcpListener
	serverGroup    *errgroup.Group
}

// New creates a TLCP Server, loading or generating SM2 certificate pairs.
// dotPort, dohPort, dohEndpoint, and dtlcpPort come from the protocol config section.
// Options groups the TLCP server construction inputs.
type Options struct {
	Certificate *config.TLCPCertificate
	// Domain is the certificate domain — the "{name}.{domain}" SNI
	// client-name suffix and the self-signed SAN base.
	Domain string
	// ClientCAFile arms inbound mTLS on the TLCP family (GB/T 38636-2020
	// §6.4.5.5): non-empty makes the TLCP and DTLCP listeners request a
	// client certificate (the §6.4.5.7 dual certificate) and abort the
	// handshake unless its chain verifies against this SM2 CA bundle.
	// Validated at config validation; loaded here.
	ClientCAFile string
	DOTPort      string
	DOHPort      string
	DOHEndpoint  string
	DTLCPPort    string
	// Riders wrap the DoH-over-TLCP HTTP stack (ODoH routes its TLCP
	// family here), injected by the wiring as plain HTTP middlewares —
	// applied in slice order, first entry outermost; empty = no rider on
	// this listener.
	TLCPRiders []func(http.Handler) http.Handler
	// TrustedProxies gates proxy-header client-IP extraction on the HTTP
	// listener (HTTPTLCP): CF-Connecting-IP / X-Forwarded-For are honoured
	// only when the socket peer falls inside one of these networks.  Nil
	// keeps the socket address (headers never trusted).
	TrustedProxies []*net.IPNet
	// SkipDOT / SkipDOH / SkipDTLCP skip the standalone listeners when the
	// shared-port mux owns the bind — decided by the assembly from the
	// port topology.
	SkipDOT   bool
	SkipDOH   bool
	SkipDTLCP bool
}

func New(opts *Options) (*Server, error) {
	if opts == nil || opts.Certificate == nil {
		return nil, errors.New("nil options or certificate config")
	}
	var signCert, encCert tlcp.Certificate
	var dtlcpSignCert, dtlcpEncCert dtlcp.Certificate
	var err error

	if opts.Certificate.SelfSigned {
		signCert, encCert, dtlcpSignCert, dtlcpEncCert, err = generateSelfSignedSMCerts(opts.Domain)
		if err != nil {
			return nil, fmt.Errorf("generate self-signed SM2 certificates: %w", err)
		}
		log.Infof("TLCP: using self-signed SM2 certificates")
	} else {
		signCert, err = tlcp.LoadX509KeyPair(opts.Certificate.SignCertFile, opts.Certificate.SignKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tlcp sign certificate: %w", err)
		}
		encCert, err = tlcp.LoadX509KeyPair(opts.Certificate.EncCertFile, opts.Certificate.EncKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tlcp enc certificate: %w", err)
		}
		dtlcpSignCert, err = dtlcp.LoadX509KeyPair(opts.Certificate.SignCertFile, opts.Certificate.SignKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load dtlcp sign certificate: %w", err)
		}
		dtlcpEncCert, err = dtlcp.LoadX509KeyPair(opts.Certificate.EncCertFile, opts.Certificate.EncKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load dtlcp enc certificate: %w", err)
		}
		log.Debugf("TLCP: using SM2 certificates from files")
	}

	// ECC only: the ECDHE suites demand a client certificate for key
	// exchange (GB/T 38636 §6.4.5.8 — gotlcp requires both the sign and
	// enc halves there); inbound mTLS instead rides the ECC suites' own
	// certificate-request path (§6.4.5.5) — ECC uses the server
	// encryption certificate and needs no client certs to exchange keys.
	tlcpConfig := &tlcp.Config{
		Certificates:     []tlcp.Certificate{signCert, encCert},
		CipherSuites:     []uint16{tlcp.ECC_SM4_GCM_SM3, tlcp.ECC_SM4_CBC_SM3},
		CurvePreferences: []tlcp.CurveID{tlcp.CurveSM2},
		SessionCache:     tlcp.NewLRUSessionCache(config.DefaultTLCPSessionCacheSize),
		VerifyConnection: func(cs tlcp.ConnectionState) error {
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "TLCP",
					Direction:  "handshake from",
					RemoteAddr: "client",
					Version:    cs.Version,
					Cipher:     tlcp.CipherSuiteName(cs.CipherSuite),
					Group:      "SM2",
					Resumed:    cs.DidResume,
					ALPN:       cs.NegotiatedProtocol,
				})
			}
			return nil
		},
	}

	// The DTLCP cookie is HMAC-SM3 over the client address and ClientHello
	// parameters (GM/T 0128-2023 §6.4.4): one server-wide secret keeps its
	// verification stateless across connections instead of per-conn random.
	cookieSecret := make([]byte, 32)
	if _, err := rand.Read(cookieSecret); err != nil {
		return nil, fmt.Errorf("generate DTLCP cookie secret: %w", err)
	}
	dtlcpConfig := &dtlcp.Config{
		Certificates:     []dtlcp.Certificate{dtlcpSignCert, dtlcpEncCert},
		CipherSuites:     []uint16{dtlcp.ECC_SM4_GCM_SM3, dtlcp.ECC_SM4_CBC_SM3},
		CurvePreferences: []dtlcp.CurveID{dtlcp.CurveSM2},
		CookieSecret:     cookieSecret,
		SessionCache:     dtlcp.NewLRUSessionCache(config.DefaultDTLCPSessionCacheSize),
		VerifyConnection: func(cs dtlcp.ConnectionState) error {
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "TLCP",
					Direction:  "DTLCP handshake from",
					RemoteAddr: "client",
					Version:    cs.Version,
					Cipher:     dtlcp.CipherSuiteName(cs.CipherSuite),
					Group:      "SM2",
					Resumed:    cs.DidResume,
					ALPN:       cs.NegotiatedProtocol,
				})
			}
			return nil
		},
	}

	// Inbound mTLS (GB/T 38636-2020 §6.4.5.5): a configured client CA
	// bundle arms RequireAndVerifyClientCert on the TLCP DoT, DoH and
	// DTLCP configs.  The §6.4.5.7 client certificate is the dual
	// certificate and the §6.4.5.9 CertificateVerify signs over the
	// encryption certificate too, so gotlcp verifies both halves.  gotlcp's
	// session cache stores the client chain (createSessionState) and
	// restores it on resumption, so ConnectionState().PeerCertificates
	// stays populated on resumed connections.
	if opts.ClientCAFile != "" {
		pool, err := config.SMClientCAPool(opts.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("load TLCP client CA file: %w", err)
		}
		tlcpConfig.ClientAuth = tlcp.RequireAndVerifyClientCert
		tlcpConfig.ClientCAs = pool
		dtlcpConfig.ClientAuth = dtlcp.RequireAndVerifyClientCert
		dtlcpConfig.ClientCAs = pool
		log.Infof("TLCP: mutual TLS enabled — client certificates required (CA: %s)", opts.ClientCAFile)
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	// The errgroup's derived context is intentionally unused: handlers take
	// s.ctx (cancelled by Shutdown's cancel) and the group exits via
	// serverGroup.Wait() — the derived ctx exists only to satisfy
	// errgroup.WithContext.
	serverGroup, _ := errgroup.WithContext(ctx)
	serverGroup.SetLimit(config.DefaultServerGoroutineLimit)

	s := &Server{
		dotPort:        opts.DOTPort,
		dohPort:        opts.DOHPort,
		dohEndpoint:    opts.DOHEndpoint,
		dtlcpPort:      opts.DTLCPPort,
		domain:         opts.Domain,
		trustedProxies: opts.TrustedProxies,
		skipDOT:        opts.SkipDOT,
		skipDOH:        opts.SkipDOH,
		skipDTLCP:      opts.SkipDTLCP,
		tlcpConfig:     tlcpConfig,
		dtlcpConfig:    dtlcpConfig,
		ctx:            ctx,
		cancel:         cancel,
		serverGroup:    serverGroup,
		dotConns:       make(map[net.Conn]struct{}),
	}
	// The ODoH TLCP family rides this DoH handler as a plain HTTP middleware
	// (built by the shared service in server/protocol/odoh — one HPKE
	// identity across the TLS, QUIC, and TLCP families); nil = family off on
	// this listener.  This package owns the integration point and never
	// touches ODoH state.
	s.dohHTTP = http.HandlerFunc(s.serveDOH)
	for _, rider := range opts.TLCPRiders {
		s.dohHTTP = rider(s.dohHTTP)
	}

	displayCertificateInfo(&signCert)

	return s, nil
}

// WrapTLCPConn wraps a raw net.Conn with the TLCP protocol handshake
// (exported for shared-port Manager).
func (s *Server) WrapTLCPConn(c net.Conn, nextProtos []string) net.Conn {
	cfg := s.tlcpConfig.Clone()
	cfg.NextProtos = nextProtos
	return tlcp.Server(c, cfg)
}

// displayCertificateInfo logs the SM2 signing certificate details.
func displayCertificateInfo(cert *tlcp.Certificate) {
	if len(cert.Certificate) == 0 {
		log.Errorf("TLCP: no certificate found")
		return
	}

	x509Cert, err := smx509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		log.Errorf("TLCP: certificate parse failed: %v", err)
		return
	}

	log.Infof("TLCP: certificate loaded: %s issued by %s, valid %s to %s (%s)",
		x509Cert.Subject.CommonName,
		x509Cert.Issuer.String(),
		x509Cert.NotBefore.Format(time.DateOnly),
		x509Cert.NotAfter.Format(time.DateOnly),
		x509Cert.SignatureAlgorithm.String())

	daysUntilExpiry := int(time.Until(x509Cert.NotAfter).Hours() / 24)
	if daysUntilExpiry <= 0 {
		log.Errorf("TLCP: certificate expired")
	} else if daysUntilExpiry <= config.DefaultCertExpiryWarnDays {
		log.Warnf("TLCP: certificate expires in %d days", daysUntilExpiry)
	}
}

// dohHandler returns the HTTP-over-TLCP DoH handler.  New keeps dohHTTP
// set; a Server built without it (handler-level tests) gets the unwrapped
// handler.
func (s *Server) dohHandler() http.Handler {
	if s.dohHTTP != nil {
		return s.dohHTTP
	}
	return http.HandlerFunc(s.serveDOH)
}

// Start launches all TLCP protocol listeners and blocks until all servers have
// exited or an error occurs.
func (s *Server) Start(dnsHandler edns.DNSHandler) error {
	if dnsHandler == nil {
		return errors.New("nil DNS handler")
	}
	s.handler = dnsHandler

	// The skip flags arrive via Options: the assembly decided from the
	// port topology that the shared-port mux owns the bind (mirrors the
	// tls server's Skip flags).  A standalone bind attempt on an
	// already-owned port would fail with EADDRINUSE and the returned
	// error tears down the whole server errgroup — which silently kills
	// every plain-TCP connection (their per-conn contexts derive from the
	// same errgroup context).
	if s.dotPort != "" && !s.skipDOT {
		if err := s.startDOTServer(); err != nil {
			return fmt.Errorf("TLCP DoT startup: %w", err)
		}
	}

	if s.dohPort != "" && !s.skipDOH {
		if err := s.startDOHServer(); err != nil {
			return fmt.Errorf("TLCP DoH startup: %w", err)
		}
	}

	if s.dtlcpPort != "" && !s.skipDTLCP {
		if err := s.startDTLCPServer(); err != nil {
			return fmt.Errorf("TLCP DTLCP startup: %w", err)
		}
	}

	return nil
}

// Shutdown gracefully stops all TLCP listeners and HTTP servers.
func (s *Server) Shutdown() error {
	log.Infof("TLCP: shutting down TLCP server")

	s.cancel(errors.New("tlcp server shutdown"))

	// Snapshot under listenerMu (Start's start* functions append under the
	// same lock); the close calls run outside it — dohServer Shutdown blocks
	// for up to DefaultShutdownTimeout.
	s.listenerMu.Lock()
	dotListeners := append([]net.Listener(nil), s.dotListeners...)
	dohServers := append([]*http.Server(nil), s.dohServers...)
	dohListeners := append([]net.Listener(nil), s.dohListeners...)
	dtlcpListeners := append([]*dtlcpListener(nil), s.dtlcpListeners...)
	s.listenerMu.Unlock()

	for _, l := range dotListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "TLCP DoT listener", "TLCP")
		}
	}
	// Wake active TLCP DoT connections — their read loops block in
	// io.ReadFull with a 60s idle deadline.
	s.listenerMu.Lock()
	for conn := range s.dotConns {
		_ = conn.SetReadDeadline(time.Unix(1, 0))
	}
	s.listenerMu.Unlock()
	for _, srv := range dohServers {
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
			_ = srv.Shutdown(ctx)
			cancel()
		}
	}
	for _, l := range dohListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "TLCP DoH listener", "TLCP")
		}
	}
	for _, l := range dtlcpListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "TLCP DTLCP listener", "TLCP")
		}
	}
	if err := s.serverGroup.Wait(); err != nil {
		log.Errorf("TLCP: server goroutine group failed: %v", err)
	}
	log.Infof("TLCP: server shut down")
	return nil
}

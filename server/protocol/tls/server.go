// Package tls provides TLS-based secure DNS server implementation supporting DoT,
// DoQ, DoH, and DoH3 protocols.
package tls

import (
	"context"
	"crypto/rand"
	stdtls "crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
	"zjdns/internal/odoh"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	eTLS "gitlab.com/go-extension/tls"
	"golang.org/x/sync/errgroup"
)

// KTLSSettings configures kernel TLS offload for DoT/DoH server listeners.
type KTLSSettings struct {
	KernelTX bool // kernel TLS TX offload (default false)
	KernelRX bool // kernel TLS RX offload (default false)
}

// Config holds the configuration for the TLS server including ports,
// certificate paths, and endpoint settings.
type Config struct {
	TLSPort        string // DoT
	QUICPort       string // DoQ
	DTLSPort       string // DTLS (RFC 8094)
	HTTPSPort      string // DoH
	HTTP3Port      string // DoH3
	ODoHPort       string // oDoH (RFC 9230)
	HTTPSEndpoint  string
	HTTP3Endpoint  string
	ODoHTargetPath string
	// ODoHRelayPath is the relay endpoint path (default /proxy).
	ODoHRelayPath string
	// ODoHConfigsPath is the key-config discovery path (default
	// /.well-known/odohconfigs).
	ODoHConfigsPath string
	// ODoHMode is one of "target" (default), "relay", or "dual".
	ODoHMode string
	// ODoHRotatePeriod rotates the target key every period (0 = off);
	// ODoHRotateOverlap keeps each retired key decryptable that long.
	ODoHRotatePeriod  time.Duration
	ODoHRotateOverlap time.Duration
	// ODoHKeySeed is the optional hex HPKE key seed; empty generates a
	// random key per boot.
	ODoHKeySeed string
	// ODoHRelayAllowPrivate lets the relay forward to private, loopback,
	// link-local, and shared-address targets (relay/dual modes).
	ODoHRelayAllowPrivate bool
	// ODoHRelaySkipTLSVerify disables target certificate verification on
	// the relay-to-target hop (relay/dual modes).
	ODoHRelaySkipTLSVerify bool
	// ODoHRelayAllowPorts is the target-port allowlist of the relay
	// (relay/dual modes); empty means DefaultODoHRelayAllowPorts.
	ODoHRelayAllowPorts []int
	SelfSigned          bool
	CertFile            string
	KeyFile             string
	Domain              string
	KTLS                *KTLSSettings
	// TrustedProxies gates proxy-header client-IP extraction on the HTTP
	// listeners (DoH, DoH3): CF-Connecting-IP / X-Forwarded-For are honoured
	// only when the socket peer falls inside one of these networks.  Nil
	// keeps the socket address (headers never trusted).
	TrustedProxies []*net.IPNet
	SkipHTTPS      bool // skip standalone HTTPS listener (shared port handled by TLCP demux)
	SkipDOT        bool // skip standalone DoT listener (shared TCP port with TLCP DoT)
	SkipDTLS       bool // skip standalone DTLS listener (shared UDP port with DTLCP)
	SkipDOQ        bool // skip standalone DoQ listener (shared UDP port with DTLCP)
	SkipHTTP3      bool // skip standalone DoH3 listener (shared UDP port with DNSCrypt)
	// SkipODOH skips the standalone oDoH listener: the HTTP-over-TLCP DoH
	// listener owns the port (oDoH rides it through the server wiring).
	SkipODOH bool
}

// protocolGroups holds one errgroup per secure-protocol family (DoT, DoQ,
// DoH3, DoH, DTLS) — see the groups field comment.
type protocolGroups struct {
	dot  *errgroup.Group
	quic *errgroup.Group
	h3   *errgroup.Group
	doh  *errgroup.Group
	dtls *errgroup.Group
}

// Server manages TLS-based secure DNS protocol listeners and their lifecycle.
type Server struct {
	cfg            *Config
	handler        edns.DNSHandler
	trustedProxies []*net.IPNet   // proxy-header client-IP gate for DoH/DoH3 (nil = socket address only)
	tlsConfig      *eTLS.Config   // TCP-based TLS (DoT, DoH) with KTLS
	baseTLSConfig  *eTLS.Config   // base config for per-listener GetConfigForClient clones
	quicTLSConfig  *stdtls.Config // QUIC-based protocols (DoQ, DoH3)
	dohHandler     http.Handler   // shared-port DOH handler (plain net/http — consumed by the shared-port demux)
	ctx            context.Context
	cancel         context.CancelCauseFunc
	// groups holds one errgroup per secure-protocol family — a single
	// shared group would let one transport's long-lived connections starve
	// the others' accepts.
	groups      *protocolGroups
	quicConnSem chan struct{} // admission cap for concurrent QUIC connections (DoQ/DoH3) — half the errgroup limit so a QUIC flood cannot starve the DoT/DTLS/DoH listeners of goroutine slots

	listenerMu    sync.Mutex // protects all listener/conn slice fields below
	dotListeners  []net.Listener
	dotConns      map[net.Conn]struct{} // active DoT conns — woken on Shutdown
	doqConns      []*net.UDPConn
	doqTransports []*quic.Transport
	doqListeners  []*quic.EarlyListener
	dohServers    []*http.Server
	h3Server      *http3.Server
	// QUIC Retry-whitelist caches (RFC 9000 §8.1) live as per-listener
	// parameters (handleDOQConnections / handleHTTP3Connections), not
	// server fields: shared-port mode runs one handler per UDP dispatch
	// shard and a shared field would be last-wins across shards.
	httpsListeners []net.Listener
	h3Conns        []*net.UDPConn
	h3Transports   []*quic.Transport
	h3Listeners    []*quic.EarlyListener
	stdCert        stdtls.Certificate // for DTLS server
	dtlsListeners  []net.Listener

	// oDoH (RFC 9230) state: serving mode, normalized target and relay
	// paths, the target key ring + published configs (target/dual), and
	// the relay forwarding client (relay/dual).
	odohMode        string
	odohTargetPath  string
	odohRelayPath   string
	odohConfigsPath string
	odohKeys        *odoh.KeyRing
	// Target-key rotation state: odohCurrent is the published keypair
	// (odohConfigs its blob), odohRetired are rotated-out keys still
	// decryptable within the overlap window.  odohMu guards all three —
	// the rotator swaps them while queries look up odohKeys.
	// odohRotator replaces odohKeys when key rotation is on: it owns the
	// published keypair (odohConfigs), the retired keys within their
	// overlap, and the decryptable ring — swapped atomically per rotation.
	odohRotator     *odoh.Rotator
	odohConfigs     []byte
	odohRelayClient *http.Client
	// odohRelayAllowPrivate records the relay destination policy: false =
	// only public targets (the dial-time gate in dialODoHRelay).
	odohRelayAllowPrivate bool
	// odohRelayPorts is the resolved target-port allowlist (fail-closed).
	odohRelayPorts map[int]struct{}
	// odohOnDOH: protocol.odoh.port equals protocol.https.port (and
	// odohOnDOH3: equals protocol.http3.port).  The DoH listeners own the
	// port and ServeHTTP routes oDoH requests to the oDoH handlers, so no
	// dedicated oDoH listener is started.
	odohOnDOH  bool
	odohOnDOH3 bool
}

// debugListener wraps a net.Listener to log every raw TCP connection before
// the TLS handshake. This helps distinguish "TCP never reached us" from
// "TCP connected but TLS handshake failed/hung".
type debugListener struct {
	net.Listener
	name string
}

const (
	// odohKeySeedSize is the minimum oDoH HPKE seed length (X25519 scalar).
	odohKeySeedSize = 32
)

func (d *debugListener) Accept() (net.Conn, error) {
	conn, err := d.Listener.Accept()
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: %s raw accept failed: %v", d.name, err)
		}
		return nil, err
	}
	if log.IsDebug() {
		log.Debugf("TLS: %s raw TCP connection from %s", d.name, conn.RemoteAddr())
	}
	return conn, nil
}

// New creates a new TLS Server with the given DNS handler and configuration,
// loading or generating the TLS certificate as specified.
func New(dnsHandler edns.DNSHandler, cfg *Config) (*Server, error) {
	if dnsHandler == nil {
		return nil, errors.New("nil DNS handler")
	}
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	var eCert eTLS.Certificate
	var sCert stdtls.Certificate
	var err error

	if cfg.SelfSigned {
		eCert, err = generateSelfSignedCert(cfg.Domain)
		if err != nil {
			return nil, fmt.Errorf("generate self-signed certificate: %w", err)
		}
		// Build standard crypto/tls certificate from the same DER + key.
		sCert = stdtls.Certificate{Certificate: eCert.Certificate, PrivateKey: eCert.PrivateKey}
		log.Infof("TLS: using self-signed certificate for domain: %s", cfg.Domain)
	} else {
		eCert, err = eTLS.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load certificate: %w", err)
		}
		sCert, err = stdtls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load certificate (std): %w", err)
		}
		log.Debugf("TLS: using certificate from files: %s, %s", cfg.CertFile, cfg.KeyFile)
	}

	// TCP-based TLS config (DoT, DoH).
	// KTLS defaults to off. Enable kernel_tx for TX offload (usually
	// safe); enable kernel_rx only if your kernel/NIC combination
	// does not produce "bad record MAC" errors.
	baseConfig := &eTLS.Config{
		KernelOptions: ktls.Options(cfg.KTLS != nil && cfg.KTLS.KernelTX, cfg.KTLS != nil && cfg.KTLS.KernelRX),
		// RFC 8998: offer the SM cipher suites (TLS_SM4_GCM_SM3/CCM_SM3) and
		// CurveSM2 key exchange by default. eTLS gates them as "extended"
		// algorithms, so they stay off without these switches. Standard clients
		// keep negotiating AES/ChaCha: SM ranks last in eTLS preference order.
		// AllSupportedExtensions puts every extended TLS extension on the wire:
		// ECH/ALPS/delegated credentials stay dormant until their feature
		// config is set, while compress_certificate is default-on — eTLS then
		// advertises zlib/brotli/zstd (RFC 8879) and compresses the
		// certificate for clients that offer it (TestServerCompressesCertificateRFC8879).
		Defaults:         eTLS.Defaults{AllSecureCipherSuites: true, AllSecureCurves: true, AllSupportedExtensions: true},
		Certificates:     []eTLS.Certificate{eCert},
		CurvePreferences: []eTLS.CurveID{},
		// Dual-stack [1.2,1.3] (MaxVersion unset = highest): TLS 1.2 clients
		// stay interoperable. RFC 8998 SM suites are 1.3-only and unaffected.
		MinVersion: eTLS.VersionTLS12,
	}

	// QUIC-based TLS config (DoQ, DoH3) — KTLS does not apply.
	baseQUICConfig := &stdtls.Config{
		Certificates:     []stdtls.Certificate{sCert},
		CurvePreferences: []stdtls.CurveID{},
		MinVersion:       stdtls.VersionTLS13,
		VerifyConnection: func(cs stdtls.ConnectionState) error {
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "TLS",
					Direction:  "QUIC handshake from",
					RemoteAddr: "client",
					Version:    cs.Version,
					Cipher:     stdtls.CipherSuiteName(cs.CipherSuite),
					Group:      cs.CurveID.String(),
					Resumed:    cs.DidResume,
				})
			}
			return nil
		},
	}

	// tlsConfig is the default per-connection TLS config for DoT/DoH.
	// Each listener sets its own GetConfigForClient via getConfigForClient()
	// so that NextProtos is scoped to the correct ALPN protocol (dot vs h2).
	tlsConfig := baseConfig.Clone()

	ctx, cancel := context.WithCancelCause(context.Background())
	// ctx is stored as s.ctx: all goroutines derive from it, and cancel
	// carries the shutdown (or startup-failure) cause.  The groups below are
	// zero-value errgroups — limit and Wait only, no derived context —
	// because errgroup's first-error cancellation would cancel the whole
	// group on any single handler error; the per-connection ctxs already
	// handle that.
	newGroup := func() *errgroup.Group {
		g := &errgroup.Group{}
		g.SetLimit(config.DefaultServerGoroutineLimit)
		return g
	}
	groups := &protocolGroups{dot: newGroup(), quic: newGroup(), h3: newGroup(), doh: newGroup(), dtls: newGroup()}

	s := &Server{
		cfg:            cfg,
		handler:        dnsHandler,
		trustedProxies: cfg.TrustedProxies,
		tlsConfig:      tlsConfig,
		baseTLSConfig:  baseConfig,
		quicTLSConfig:  baseQUICConfig,
		stdCert:        sCert,
		ctx:            ctx,
		cancel:         cancel,
		groups:         groups,
		quicConnSem:    make(chan struct{}, config.DefaultServerGoroutineLimit/2),
		dotConns:       make(map[net.Conn]struct{}),
	}

	// Pre-build the DOH handler so the TLCP server can reuse it for
	// shared-port HTTPS+HTTPoverTLCP demux (server.go constructs the
	// demux and passes this handler to the TLS side).
	s.dohHandler = http.HandlerFunc(s.ServeHTTP)

	if err := s.initODoH(); err != nil {
		return nil, err
	}

	s.displayCertificateInfo(&eCert)

	return s, nil
}

// initODoH prepares the oDoH (RFC 9230) listener state: serving mode,
// normalized query endpoint, the target key pair (target/dual) and the relay
// forwarding client (relay/dual).  Failures (bad hex seed) abort startup —
// the config validator catches most of them earlier.
func (s *Server) initODoH() error {
	if s.cfg.ODoHPort == "" {
		return nil
	}
	switch s.cfg.ODoHMode {
	case "", config.ODoHModeTarget, config.ODoHModeRelay, config.ODoHModeDual:
	default:
		return fmt.Errorf("invalid odoh mode %q", s.cfg.ODoHMode)
	}
	s.odohMode = s.cfg.ODoHMode
	if s.odohMode == "" {
		s.odohMode = config.ODoHModeTarget
	}
	s.odohTargetPath = s.cfg.ODoHTargetPath
	if s.odohTargetPath == "" {
		s.odohTargetPath = config.DefaultODoHTargetPath
	}
	if !strings.HasPrefix(s.odohTargetPath, "/") {
		s.odohTargetPath = "/" + s.odohTargetPath
	}
	s.odohRelayPath = s.cfg.ODoHRelayPath
	if s.odohRelayPath == "" {
		s.odohRelayPath = config.DefaultODoHRelayPath
	}
	if !strings.HasPrefix(s.odohRelayPath, "/") {
		s.odohRelayPath = "/" + s.odohRelayPath
	}
	s.odohConfigsPath = s.cfg.ODoHConfigsPath
	if s.odohConfigsPath == "" {
		s.odohConfigsPath = config.DefaultODoHConfigsPath
	}
	if !strings.HasPrefix(s.odohConfigsPath, "/") {
		s.odohConfigsPath = "/" + s.odohConfigsPath
	}
	// oDoH rides the DoH listeners when it shares their port: TLS and,
	// through the shared-port demux, TLCP record layers on the DoH port;
	// QUIC on the DoH3 port.
	s.odohOnDOH = s.cfg.ODoHPort == s.cfg.HTTPSPort
	s.odohOnDOH3 = s.cfg.HTTP3Port != "" && s.cfg.ODoHPort == s.cfg.HTTP3Port

	if s.odohMode == config.ODoHModeTarget || s.odohMode == config.ODoHModeDual {
		seed, err := odohSeed(s.cfg.ODoHKeySeed)
		if err != nil {
			return err
		}
		kp, err := odoh.NewKeyPairFromSeed(odoh.DefaultKEMID, odoh.DefaultKDFID, odoh.DefaultAEADID, seed)
		if err != nil {
			return fmt.Errorf("generate oDoH key pair: %w", err)
		}
		s.odohKeys = odoh.NewKeyRing(kp)
		s.odohConfigs = kp.Configs()
		if s.cfg.ODoHRotatePeriod > 0 {
			overlap := s.cfg.ODoHRotateOverlap
			if overlap == 0 {
				overlap = config.DefaultODoHKeyRotationOverlap
			}
			s.odohRotator = odoh.NewRotator(kp, overlap)
			log.Infof("TLS: oDoH key rotation every %s (overlap %s)", s.cfg.ODoHRotatePeriod, overlap)
		}
		log.Infof("TLS: oDoH target key ready (key_id %x)", kp.KeyID())
	}
	if s.odohMode == config.ODoHModeRelay || s.odohMode == config.ODoHModeDual {
		// A relay is reachable by any client, so the destination policy is
		// strict by default: public targets only, private ones by explicit
		// opt-in (otherwise a door into the operator's own network).
		s.odohRelayAllowPrivate = s.cfg.ODoHRelayAllowPrivate
		ports := s.cfg.ODoHRelayAllowPorts
		if len(ports) == 0 {
			ports = config.DefaultODoHRelayAllowPorts
		}
		s.odohRelayPorts = make(map[int]struct{}, len(ports))
		for _, p := range ports {
			s.odohRelayPorts[p] = struct{}{}
		}
		log.Infof("TLS: oDoH relay target ports: %v", ports)
		s.odohRelayClient = s.newODoHRelayClient()
		if s.odohRelayAllowPrivate {
			log.Warnf("TLS: oDoH relay allows private targets (relay_allow_private) — reachable by any client")
		}
		if s.cfg.ODoHRelaySkipTLSVerify {
			log.Warnf("TLS: oDoH relay skips target certificate verification (relay_skip_tls_verify)")
		}
	}
	return nil
}

// odohSeed decodes the configured hex key seed, or generates a random one.
func odohSeed(hexSeed string) ([]byte, error) {
	if hexSeed == "" {
		seed := make([]byte, odohKeySeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, fmt.Errorf("generate oDoH seed: %w", err)
		}
		return seed, nil
	}
	seed, err := hex.DecodeString(hexSeed)
	if err != nil {
		return nil, fmt.Errorf("decode odoh key_seed: %w", err)
	}
	if len(seed) < odohKeySeedSize {
		return nil, fmt.Errorf("odoh key_seed too short: %d bytes, want at least %d", len(seed), odohKeySeedSize)
	}
	return seed, nil
}

// Start launches all secure DNS protocol listeners (DoT, DoQ, DoH, DoH3) and
// blocks until all servers have exited or an error occurs.  Each protocol is
// independently controlled by its port in Config.
func (s *Server) Start() error {
	errChan := make(chan error, 1)

	g, ctx := errgroup.WithContext(s.ctx)

	if s.cfg.HTTPSPort != "" && !s.cfg.SkipHTTPS {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("DoH server")
			if err := s.startDOHServer(s.cfg.HTTPSPort); err != nil {
				return fmt.Errorf("DoH startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	if s.odohRotator != nil {
		period := s.cfg.ODoHRotatePeriod
		g.Go(func() error {
			defer zdnsutil.HandlePanic("oDoH key rotation")
			ticker := time.NewTicker(period)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case now := <-ticker.C:
					fresh := s.odohRotator.Rotate(now)
					log.Infof("TLS: oDoH target key rotated (key_id %x, %d retired key(s) decryptable)", fresh.KeyID(), s.odohRotator.RetiredCount())
				}
			}
		})
	}

	if s.cfg.ODoHPort != "" {
		// The standalone listener binds the TCP side of the port unless a
		// DoH listener already owns it: the HTTPS listener (oDoH rides it)
		// or, through the server wiring, the HTTP-over-TLCP one.
		if !s.odohOnDOH && !s.cfg.SkipODOH {
			g.Go(func() error {
				defer zdnsutil.HandlePanic("oDoH server")
				if err := s.startODoHServer(s.cfg.ODoHPort); err != nil {
					return fmt.Errorf("oDoH startup: %w", err)
				}
				<-ctx.Done()
				return nil
			})
		}
		var riders []string
		if s.odohOnDOH {
			// ServeHTTP routes oDoH requests on the DoH listeners: TLS and,
			// through the shared-port demux, TLCP record layers.
			riders = append(riders, "DoH")
		}
		if s.odohOnDOH3 {
			riders = append(riders, "DoH3")
		}
		switch {
		case len(riders) == 2:
			log.Infof("TLS: oDoH served on the DoH and DoH3 listeners (port %s, mode %s, target %s)", s.cfg.ODoHPort, s.odohMode, s.odohTargetPath)
		case len(riders) == 1:
			log.Infof("TLS: oDoH served on the %s listener (port %s, mode %s, target %s)", riders[0], s.cfg.ODoHPort, s.odohMode, s.odohTargetPath)
		case s.cfg.SkipODOH:
			// The HTTP-over-TLCP listener owns the port; the server wiring
			// logs it.
		}
	}

	if s.cfg.HTTP3Port != "" && !s.cfg.SkipHTTP3 {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("DoH3 server")
			if err := s.startDOH3Server(s.cfg.HTTP3Port); err != nil {
				return fmt.Errorf("DoH3 startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	if s.cfg.TLSPort != "" && !s.cfg.SkipDOT {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("DoT server")
			if err := s.startDOTServer(); err != nil {
				return fmt.Errorf("DoT startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	if s.cfg.QUICPort != "" && !s.cfg.SkipDOQ {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("DoQ server")
			if err := s.startDOQServer(); err != nil {
				return fmt.Errorf("DoQ startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	if s.cfg.DTLSPort != "" && !s.cfg.SkipDTLS {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("DTLS server")
			if err := s.startDTLSServer(); err != nil {
				return fmt.Errorf("DTLS startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	go func() {
		defer zdnsutil.HandlePanic("TLS server coordinator")
		if err := g.Wait(); err != nil {
			select {
			case errChan <- err:
			default:
			}
		}
		close(errChan)
	}()

	for err := range errChan {
		if err != nil {
			// Only the first protocol startup error matters — it triggers
			// cancellation of all other listeners that may have already
			// started accepting connections, preventing partial startup.
			s.cancel(fmt.Errorf("tls startup failed: %w", err))
			// Close the listeners bound so far: their accept loops do not
			// observe ctx, so without this the coordinator's g.Wait() never
			// returns and Start (and the whole process) hangs on a partial
			// startup failure.
			s.closeListeners()
			return err
		}
	}

	return nil
}

// closeListeners closes all bound listeners and UDP sockets. Used by the
// startup-error path in Start to unblock accept loops that do not observe
// context cancellation.
func (s *Server) closeListeners() {
	s.listenerMu.Lock()
	defer s.listenerMu.Unlock()
	for _, l := range s.dotListeners {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, l := range s.doqListeners {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, c := range s.doqConns {
		if c != nil {
			_ = c.Close()
		}
	}
	for _, l := range s.httpsListeners {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, l := range s.h3Listeners {
		if l != nil {
			_ = l.Close()
		}
	}
	for _, c := range s.h3Conns {
		if c != nil {
			_ = c.Close()
		}
	}
	for _, l := range s.dtlsListeners {
		if l != nil {
			_ = l.Close()
		}
	}
}

// Shutdown gracefully stops all secure DNS listeners and waits for server
// goroutines to finish.
func (s *Server) Shutdown() error {
	log.Infof("TLS: shutting down secure DNS server")

	s.cancel(errors.New("tls server shutdown"))

	// Snapshot the listener/conn references under listenerMu: Start's
	// protocol goroutines append to these slices under the same lock
	// (tls.go:41, https.go:52, quic.go:56, http3.go:38, dtls.go:60), and the
	// signal handler is armed before Start, so a signal arriving during
	// listener startup runs Shutdown concurrently with those appends —
	// iterating without the lock is a data race on the slice headers.
	// The close calls themselves run outside the lock: h3Server/dohServers
	// Shutdown block for up to DefaultShutdownTimeout and must not hold it.
	s.listenerMu.Lock()
	dotListeners := append([]net.Listener(nil), s.dotListeners...)
	doqListeners := append([]*quic.EarlyListener(nil), s.doqListeners...)
	doqConns := append([]*net.UDPConn(nil), s.doqConns...)
	doqTransports := append([]*quic.Transport(nil), s.doqTransports...)
	dohServers := append([]*http.Server(nil), s.dohServers...)
	httpsListeners := append([]net.Listener(nil), s.httpsListeners...)
	h3Listeners := append([]*quic.EarlyListener(nil), s.h3Listeners...)
	h3Transports := append([]*quic.Transport(nil), s.h3Transports...)
	h3Conns := append([]*net.UDPConn(nil), s.h3Conns...)
	dtlsListeners := append([]net.Listener(nil), s.dtlsListeners...)
	h3Server := s.h3Server
	s.listenerMu.Unlock()

	for _, l := range dotListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "DoT listener", "TLS")
		}
	}
	// Wake active DoT connections: their read loops block in io.ReadFull
	// with a 60s idle deadline refreshed only on success, so serverGroup.Wait
	// below would otherwise stall up to 60s per connection. A zero deadline
	// makes every blocked Read return a timeout immediately.
	s.listenerMu.Lock()
	for conn := range s.dotConns {
		_ = conn.SetReadDeadline(time.Unix(1, 0))
	}
	s.listenerMu.Unlock()
	for _, l := range doqListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "DoQ listener", "TLS")
		}
	}
	for _, c := range doqConns {
		if c != nil {
			zdnsutil.CloseWithLog(c, "DoQ socket", "TLS")
		}
	}
	for _, t := range doqTransports {
		if t != nil {
			_ = t.Close()
		}
	}
	if h3Server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		defer cancel()
		_ = h3Server.Shutdown(ctx) // _ = error: best-effort shutdown sweep
	}
	for _, srv := range dohServers {
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
			_ = srv.Shutdown(ctx) // _ = error: best-effort shutdown sweep
			cancel()
		}
	}
	for _, l := range httpsListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "HTTPS listener", "TLS")
		}
	}
	for _, l := range h3Listeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "HTTP/3 listener", "TLS")
		}
	}
	for _, t := range h3Transports {
		if t != nil {
			_ = t.Close()
		}
	}
	for _, c := range h3Conns {
		if c != nil {
			zdnsutil.CloseWithLog(c, "DoH3 socket", "TLS")
		}
	}
	for _, l := range dtlsListeners {
		if l != nil {
			zdnsutil.CloseWithLog(l, "DTLS listener", "TLS")
		}
	}

	for name, g := range map[string]*errgroup.Group{
		"DoT": s.groups.dot, "DoQ": s.groups.quic, "DoH3": s.groups.h3, "DoH": s.groups.doh, "DTLS": s.groups.dtls,
	} {
		if err := g.Wait(); err != nil {
			log.Errorf("TLS: server goroutines finished with error: %v (%s)", err, name)
		}
	}

	log.Infof("TLS: secure DNS server shut down")
	return nil
}

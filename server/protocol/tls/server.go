// Package tls provides TLS-based secure DNS server implementation supporting DoT,
// DoQ, DoH, and DoH3 protocols.
package tls

import (
	"cmp"
	"context"
	"crypto/rand"
	stdtls "crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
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

// ODOHFamily holds one oDoH transport family's endpoint config: serving
// mode, the three endpoint paths, and the relay forwarding policy.  The
// HPKE key identity is shared by all families (ODOHKeySeed / rotation
// fields on Config).
type ODOHFamily struct {
	// Port is the family's enable switch.  Only the TLS family (ODOH) may
	// own a listener: it rides the DoH listener when the port equals
	// HTTPSPort, otherwise a standalone oDoH listener binds it.  The QUIC
	// and TLCP families ride DoH3 / DoH-TLCP (their port equals the
	// ridden listener's, enforced by config validation).
	Port       string
	Mode       string // "target" (default), "relay", or "dual"
	TargetPath string
	// RelayPath is the relay endpoint path (default /proxy).
	RelayPath string
	// ConfigsPath is the key-config discovery path (default
	// /.well-known/odohconfigs).
	ConfigsPath string
	// RelayAllowPrivate lets the relay forward to private, loopback,
	// link-local, and shared-address targets (relay/dual modes).
	RelayAllowPrivate bool
	// RelaySkipTLSVerify disables target certificate verification on
	// the relay-to-target hop (relay/dual modes).
	RelaySkipTLSVerify bool
	// RelayAllowPorts is the target-port allowlist of the relay
	// (relay/dual modes); empty means DefaultODoHRelayAllowPorts.
	RelayAllowPorts []int
}

// Config holds the configuration for the TLS server including ports,
// certificate paths, and endpoint settings.
type Config struct {
	TLSPort       string // DoT
	QUICPort      string // DoQ
	DTLSPort      string // DTLS (RFC 8094)
	HTTPSPort     string // DoH
	HTTP3Port     string // DoH3
	HTTPSEndpoint string
	HTTP3Endpoint string
	// ODoH / ODOH3 / ODOHTLCP are the three oDoH transport families (RFC
	// 9230): over TLS (rides DoH or a standalone listener), over QUIC
	// (rides DoH3), and over TLCP (rides the HTTP-over-TLCP listener,
	// wired through the server wiring's UseDOH).
	ODOH     ODOHFamily
	ODOH3    ODOHFamily
	ODOHTLCP ODOHFamily
	// ODoHRotatePeriod rotates the shared target key every period
	// (0 = off); ODoHRotateOverlap keeps each retired key decryptable
	// that long.
	ODoHRotatePeriod  time.Duration
	ODoHRotateOverlap time.Duration
	// ODoHKeySeed is the optional hex HPKE key seed; empty generates a
	// random key per boot.
	ODoHKeySeed string
	SelfSigned  bool
	CertFile    string
	KeyFile     string
	Domain      string
	KTLS        *KTLSSettings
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

	// oDoH (RFC 9230) state: one resolved family per configured transport
	// block (odoh over TLS, odoh3 over QUIC, odoh_tlcp over TLCP), plus
	// the HPKE identity shared by all of them — the target key ring, the
	// published configs blob, and the rotator when rotation is on.
	// Paths, mode, and relay policy are strictly per family; keys are
	// strictly shared (one logical target, one ObliviousDoHConfigs).
	odohTLS  *odohFamily // protocol.odoh — rides DoH or binds standalone
	odohQUIC *odohFamily // protocol.odoh3 — rides DoH3
	odohTLCP *odohFamily // protocol.odoh_tlcp — rides DoH-TLCP via ODoHTLCPRouter
	odohKeys *odoh.KeyRing
	// odohRotator owns the published keypair (odohConfigs), the retired
	// keys within their overlap, and the decryptable ring — swapped
	// atomically per rotation.  nil when rotation is off.
	odohRotator *odoh.Rotator
	odohConfigs []byte
}

// odohFamily is one oDoH transport family's resolved endpoint: serving
// mode, normalized paths, and the relay forwarding policy.  Read-only
// after initODoH.
type odohFamily struct {
	proto       string // config.ProtoODOH / ProtoODOH3 / ProtoODOHTLCP — RequestMeta tag
	name        string // "odoh" / "odoh3" / "odoh_tlcp" — log identity
	port        string // enable switch; also the standalone-bind port for the TLS family
	onDOH       bool   // served through ServeHTTP routing on the DoH/DoH3 listeners (TLS family: rides HTTPS; QUIC family: always)
	mode        string
	targetPath  string
	relayPath   string
	configsPath string
	// relayAllowPrivate records the relay destination policy: false =
	// only public targets (the dial-time gate in dialODoHRelay).
	relayAllowPrivate bool
	// relaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop (baked into relayClient's transport at init).
	relaySkipTLSVerify bool
	// relayPorts is the resolved target-port allowlist (fail-closed).
	relayPorts  map[int]struct{}
	relayClient *http.Client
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

// initODoH prepares the oDoH (RFC 9230) state: one resolved family per
// configured transport block (odoh / odoh3 / odoh_tlcp), and the HPKE key
// identity shared by every family (target/dual) plus per-family relay
// forwarding clients (relay/dual).  Failures (bad hex seed) abort startup —
// the config validator catches most of them earlier.
func (s *Server) initODoH() error {
	for _, fam := range []struct {
		dst   **odohFamily
		cfgc  *ODOHFamily
		proto string
		name  string
		onDOH bool
	}{
		{dst: &s.odohTLS, cfgc: &s.cfg.ODOH, proto: config.ProtoODOH, name: "odoh"},
		{dst: &s.odohQUIC, cfgc: &s.cfg.ODOH3, proto: config.ProtoODOH3, name: "odoh3", onDOH: true},
		{dst: &s.odohTLCP, cfgc: &s.cfg.ODOHTLCP, proto: config.ProtoODOHTLCP, name: "odoh_tlcp"},
	} {
		if fam.cfgc.Port == "" {
			continue // family off
		}
		f, err := newODoHFamily(fam.proto, fam.name, fam.cfgc)
		if err != nil {
			return err
		}
		// The TLS family rides the DoH listener when it shares its port;
		// otherwise its standalone listener owns the port.  The QUIC
		// family always rides DoH3; the TLCP family is routed through
		// ODoHTLCPRouter by the server wiring.
		f.onDOH = fam.onDOH || fam.cfgc.Port == s.cfg.HTTPSPort
		*fam.dst = f
	}
	if s.odohTLS == nil && s.odohQUIC == nil && s.odohTLCP == nil {
		return nil
	}
	// One HPKE identity for every family: any target/dual family derives
	// the shared key pair once (a fixed seed reproduces the same keys —
	// restarts and families all converge on one logical target).
	for _, f := range []*odohFamily{s.odohTLS, s.odohQUIC, s.odohTLCP} {
		if f == nil || (f.mode != config.ODoHModeTarget && f.mode != config.ODoHModeDual) {
			continue
		}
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
		break // the identity is shared — build it once
	}
	// Per-family relay policy: a relay is reachable by any client, so the
	// destination policy is strict by default (public targets only,
	// private ones by explicit opt-in — otherwise a door into the
	// operator's own network).
	for _, f := range []*odohFamily{s.odohTLS, s.odohQUIC, s.odohTLCP} {
		if f == nil || (f.mode != config.ODoHModeRelay && f.mode != config.ODoHModeDual) {
			continue
		}
		ports := f.relayPortList()
		log.Infof("TLS: oDoH (%s) relay target ports: %v", f.name, ports)
		f.relayClient = s.newODoHRelayClient(f)
		if f.relayAllowPrivate {
			log.Warnf("TLS: oDoH (%s) relay allows private targets (relay_allow_private) — reachable by any client", f.name)
		}
		if f.relaySkipTLSVerify {
			log.Warnf("TLS: oDoH (%s) relay skips target certificate verification (relay_skip_tls_verify)", f.name)
		}
	}
	return nil
}

// newODoHFamily resolves one transport family's block: serving mode and
// normalized endpoint paths.
func newODoHFamily(proto, name string, c *ODOHFamily) (*odohFamily, error) {
	switch c.Mode {
	case "", config.ODoHModeTarget, config.ODoHModeRelay, config.ODoHModeDual:
	default:
		return nil, fmt.Errorf("invalid %s mode %q", name, c.Mode)
	}
	normalize := func(p, def string) string {
		if p == "" {
			p = def
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p
	}
	ports := c.RelayAllowPorts
	if len(ports) == 0 {
		ports = config.DefaultODoHRelayAllowPorts
	}
	relayPorts := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		relayPorts[p] = struct{}{}
	}
	return &odohFamily{
		proto:              proto,
		name:               name,
		port:               c.Port,
		mode:               cmp.Or(c.Mode, config.ODoHModeTarget),
		targetPath:         normalize(c.TargetPath, config.DefaultODoHTargetPath),
		relayPath:          normalize(c.RelayPath, config.DefaultODoHRelayPath),
		configsPath:        normalize(c.ConfigsPath, config.DefaultODoHConfigsPath),
		relayAllowPrivate:  c.RelayAllowPrivate,
		relaySkipTLSVerify: c.RelaySkipTLSVerify,
		relayPorts:         relayPorts,
	}, nil
}

// relayPortList returns the family's target-port allowlist sorted for
// stable logs.
func (f *odohFamily) relayPortList() []int {
	out := make([]int, 0, len(f.relayPorts))
	for p := range f.relayPorts {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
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

	// oDoH TLS family: rides the DoH listener on its port, else binds the
	// standalone oDoH listener.
	if f := s.odohTLS; f != nil {
		if f.onDOH {
			log.Infof("TLS: oDoH served on the DoH listener (port %s, mode %s, target %s)", f.port, f.mode, f.targetPath)
		} else {
			fam := f
			g.Go(func() error {
				defer zdnsutil.HandlePanic("oDoH server")
				if err := s.startODoHServer(fam); err != nil {
					return fmt.Errorf("oDoH startup: %w", err)
				}
				<-ctx.Done()
				return nil
			})
		}
	}
	// oDoH QUIC family always rides DoH3; the TLCP family is logged by the
	// server wiring (protocols.go) next to its UseDOH call.
	if f := s.odohQUIC; f != nil {
		log.Infof("TLS: oDoH3 served on the DoH3 listener (mode %s, target %s)", f.mode, f.targetPath)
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

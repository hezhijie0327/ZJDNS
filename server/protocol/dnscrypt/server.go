package dnscrypt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/dnscert"
	"zjdns/edns"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pool"
	"zjdns/internal/statestore"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"github.com/cloudflare/circl/sign/ed25519"
)

// relayMode is the anonymized rider's role split: "dual" (default) serves
// decrypting queries and the relay frame branch together; "relay" is the
// pure relay of draft-denis-dprive-dnscrypt §10.3 — its MUST list is
// self-contained (no provider-side decrypting duty), so regular DNSCrypt
// queries are refused outright.  "target" is the riderless listener
// itself and never reaches here.
type relayMode string

// Server is a DNSCrypt v2 server that listens on UDP and TCP.
type Server struct {
	keys []keyEntry // [current, previous, ...], newest first

	handler      edns.DNSHandler
	port         string
	providerName string
	// relayMode is the anonymized rider's role split (dual default; relay
	// = the pure §10.3 relay — regular queries are refused).
	relayMode relayMode
	// renewal is the key-window minting interval: the configured
	// key_rotation_period, defaulting to the reference 8h.
	renewal        time.Duration
	certificateCfg *config.DNSCryptCertificate
	udpConns       []*net.UDPConn
	tcpListeners   []net.Listener
	wg             *sync.WaitGroup
	tcpConns       map[net.Conn]struct{}
	mu             sync.RWMutex
	started        atomic.Bool
	// keySnapshot is the immutable keys+sharedKeyCache view read atomically
	// by the per-packet hot path (see publishKeys).
	keySnapshot atomic.Pointer[keySnapshot]
	ctx         context.Context
	cancel      context.CancelCauseFunc

	// signingSK is the Ed25519 provider identity key.  It stays fixed across
	// resolver-key rotations — the sdns:// stamp encodes only this key.
	signingSK ed25519.PrivateKey

	// ticketKeys seals/opens PQ resumption tickets (§11.7).  The current
	// generation is a fresh random TK per run — never derived from the
	// signing key — and rotates on the cert-renewal cadence; the previous
	// generation remains openable for one interval (tickets live 600s ≪ 8h).
	// Published via atomic.Pointer so the per-packet hot path reads it
	// lock-free (same discipline as keySnapshot).  Memory-only: a restart
	// mints fresh keys and clients fall back to initial queries.
	ticketKeys atomic.Pointer[ticketKeyRing]

	// Rotation goroutine control.
	rotateCh chan struct{} // closed when rotation goroutine should stop

	// workerCap limits concurrent handler goroutines to prevent unbounded
	// goroutine creation under high load.  UDP per-packet + TCP per-connection
	// handlers share the cap.
	workerCap chan struct{}

	// store is the unified state file's dnscrypt namespace; nil disables
	// persistence (identity re-minted per run).
	store *statestore.Namespace

	// sharedKeyCache avoids recomputing X25519 per query for classical
	// DNSCrypt (RFC §8).  Cleared on key rotation.
	sharedKeyCache *lrumap.Map[[32]byte, [32]byte]

	// replayCache bounds repeated identical encrypted queries per
	// (client magic, client nonce half, client key prefix): UDP
	// retransmits are legitimate, a flood repeating one captured datagram
	// is not — occurrences beyond DefaultDNSCryptReplayAllow inside the
	// window are dropped.
	replayCache *lrumap.Map[replayKey, *replayEntry]

	// relay serves Anonymized DNSCrypt relay queries
	// (certificate.dnscrypt.anonymized_dns).  Nil when the relay is
	// disabled (default): relay-magic datagrams then fall through to the
	// regular handshake path and are dropped there.
	relay *relayConfig

	// relayStats is the stats sink for relay-role exchanges (nil = relay
	// traffic unrecorded); installed by the wiring before Start.
	relayStats RelayRecorder
}

// New creates a new DNSCrypt Server from the given configuration.
// port is the listener port; providerName is auto-derived as
// "2.dnscrypt-cert.<ddr.domain>" when empty; store persists the cert
// windows across restarts (nil disables persistence).
// keySnapshot is the immutable view of the key windows and shared-key cache
// published after every rotation.  The per-packet hot path (hasClientMagic,
// decrypt) reads it atomically instead of taking s.mu.RLock per packet.
type keySnapshot struct {
	keys           []keyEntry
	sharedKeyCache *lrumap.Map[[32]byte, [32]byte]
}

// isStarted is lock-free: the flag is an atomic.Bool (all transitions still
// under s.mu, so Shutdown ordering is unchanged).
const (
	relayModeDual  relayMode = "dual"
	relayModeRelay relayMode = "relay"
)

func (s *Server) isStarted() bool {
	return s.started.Load()
}

// hasClientMagic checks whether b matches any active cert's client magic
// (checks both classical and PQ certs in every key window).  Lock-free via
// the immutable key snapshot — it runs on the per-packet hot path.
func (s *Server) hasClientMagic(b []byte) bool {
	ks := s.keySnapshot.Load()
	if ks == nil {
		return false
	}
	for _, k := range ks.keys {
		if bytes.Equal(b, k.pair.Classical.ClientMagic[:]) {
			return true
		}
		if bytes.Equal(b, k.pair.PQ.ClientMagic[:]) {
			return true
		}
	}
	return false
}

func New(certificateCfg *config.DNSCryptCertificate, anonymized *config.RelayPolicy, mode, port, providerName string, store *statestore.Namespace) (*Server, error) {
	// ── Signing identity ───────────────────────────────────────────────────
	// Explicit keys are required — like TLS requires a certificate.  The
	// Ed25519 identity is pinned in config so the sdns:// stamp stays valid
	// across restarts.  Generate one with `zjdns --generate dnscrypt`.
	if certificateCfg.PublicKey == "" || certificateCfg.PrivateKey == "" {
		return nil, errors.New("certificate.dnscrypt.public_key and private_key are required — generate them with `zjdns --generate dnscrypt`")
	}
	// Config shape before crypto: the cheap structural validation (port,
	// relay policy, rider mode) fails fast, so an invalid mode never pays
	// for key decoding, state restore or window minting.
	if port == "" {
		port = config.DefaultDNSCryptPort
	}
	relay, err := newRelayConfig(anonymized, port)
	if err != nil {
		return nil, err
	}
	// The anonymized rider's mode: dual (default) or the pure relay.  A
	// mode without a relay policy would refuse everything — "target" is
	// the riderless listener — so it is rejected at construction.
	m := relayModeDual
	if mode != "" {
		m = relayMode(mode)
	}
	if m != relayModeDual && m != relayModeRelay {
		return nil, fmt.Errorf("anonymized rider mode must be \"dual\" or \"relay\", got %q", mode)
	}
	if m == relayModeRelay && relay == nil {
		return nil, errors.New("anonymized rider mode \"relay\" requires a relay policy")
	}
	skBytes, err := dnscryptcrypto.HexDecodeKey(certificateCfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decoding ed25519 private key: %w", err)
	}
	// The public_key half of the pair must match the private key: an
	// inconsistent pair makes the server sign certificates that NO client
	// can verify, and every query fails with "no valid dnscrypt
	// certificate" — far from the config that caused it.  Ed25519 private
	// keys carry their public half in the last 32 bytes, so the check is a
	// plain comparison.
	if len(skBytes) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(skBytes))
	}
	signingSK := ed25519.PrivateKey(skBytes)
	signingPK, ok := signingSK.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing key is not Ed25519")
	}
	cfgPK, pErr := dnscryptcrypto.HexDecodeKey(certificateCfg.PublicKey)
	if pErr != nil {
		return nil, fmt.Errorf("decoding ed25519 public key: %w", pErr)
	}
	if !bytes.Equal(cfgPK, signingPK) {
		return nil, errors.New("public_key does not match private_key — the server would sign certificates no client can verify")
	}
	rc := dnscert.ResolverConfig{
		ProviderName: providerName,
		PublicKey:    dnscryptcrypto.HexEncodeKey(signingPK),
		PrivateKey:   certificateCfg.PrivateKey,
	}

	// ── Restore or create cert windows ─────────────────────────────────────
	// Persisted windows are only reused while the identity matches: a config
	// key change means the old windows are re-signed under a new identity,
	// so a fresh window is minted instead.
	var persistedWindows []windowRecord
	if store != nil {
		identity, windowsBlob, err := loadDNSCryptState(store)
		if err != nil {
			log.Warnf("DNSCRYPT: state load failed (starting fresh): %v", err)
		} else if len(identity) == 96 {
			if !bytes.Equal(signingPK, identity[64:96]) {
				log.Warnf("DNSCRYPT: config public_key changed, dropping old persisted state")
			} else {
				// _ = error: corrupt persisted windows fall back to a fresh
				// generation below (windowsFromState returns nil) — logged,
				// not fatal.
				persistedWindows, err = decodeWindows(windowsBlob)
				if err != nil {
					log.Warnf("DNSCRYPT: corrupt persisted windows, starting fresh: %v", err)
				} // else: window count is logged once below (restored N from snapshot)
			}
		}
	}

	var entries []keyEntry
	if windows := windowsFromState(persistedWindows); len(windows) > 0 {
		restored, err := windowsToKeyEntries(&rc, windows)
		if err != nil {
			log.Warnf("DNSCRYPT: restoring windows failed (starting fresh): %v", err)
		} else {
			entries = restored
			log.Infof("DNSCRYPT: restored %d cert window(s) from snapshot", len(restored))
		}
	}
	if len(entries) == 0 {
		// Mint a fresh window from a random seed; the seed chain extends it
		// forward on each renewal.  Generate the resolver keys explicitly:
		// the classical cert carries rc.ResolverSk verbatim, so an empty rc
		// would silently produce a cert keyed to all zeros.
		sk, pk, err := dnscryptcrypto.GenerateRandomKeyPair()
		if err != nil {
			return nil, fmt.Errorf("generating resolver keys: %w", err)
		}
		rc.ResolverSk = dnscryptcrypto.HexEncodeKey(sk[:])
		rc.ResolverPk = dnscryptcrypto.HexEncodeKey(pk[:])
		now := dnscryptcrypto.NowUnix32()
		pair, err := rc.NewCertPair(now, now+uint32(config.DefaultDNSCryptCertificateTTL/time.Second))
		if err != nil {
			return nil, fmt.Errorf("creating certificate pair: %w", err)
		}
		entries = []keyEntry{newKeyEntry(pair)}
		log.Debugf("DNSCRYPT: generated initial key pair (serial=%d)", pair.Classical.Serial)
	}

	// ── Ticket key (PQ resumption, §11.7) ─────────────────────────────────
	// Fresh random TK per run: memory-only and independent of the long-lived
	// signing identity, so a restart implicitly rotates it (clients holding
	// an old ticket fall back to an initial query) and the sealing key never
	// outlives the process.  The ticket-key ID is the first 4 bytes of
	// SHA-256(TK); rotation on the renewal cadence lives in rotateTicketKey.
	ticketGen, err := newTicketKeyGen()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(context.Background())

	s := &Server{
		keys:           entries,
		port:           port,
		providerName:   providerName,
		relayMode:      m,
		certificateCfg: certificateCfg,
		tcpConns:       make(map[net.Conn]struct{}),
		wg:             &sync.WaitGroup{},
		ctx:            ctx,
		cancel:         cancel,
		signingSK:      signingSK,
		rotateCh:       make(chan struct{}),
		// Shares DefaultServerGoroutineLimit with the other listeners — the
		// unified server-side concurrency cap (defaults.go).
		workerCap:      make(chan struct{}, config.DefaultServerGoroutineLimit),
		sharedKeyCache: lrumap.New[[32]byte, [32]byte](config.DefaultDNSCryptSharedKeyCacheSize),
		replayCache:    lrumap.New[replayKey, *replayEntry](config.DefaultDNSCryptReplayCacheSize),
		relay:          relay,
		store:          store,
	}
	s.renewal = config.DefaultDNSCryptCertificateRenewal
	if certificateCfg.KeyRotationPeriod != "" {
		if d, err := time.ParseDuration(certificateCfg.KeyRotationPeriod); err == nil {
			s.renewal = d
		}
	}
	s.ticketKeys.Store(&ticketKeyRing{cur: ticketGen})
	s.publishKeys()

	// Catch up renewals missed while the server was stopped: purge expired
	// windows and mint every window up to now+renewal from the seed chain,
	// persisting the result (ref: updater.update() at startup).
	s.updateKeys()

	return s, nil
}

// SetHandler configures the DNS handler used for resolving decrypted
// queries.  Must be called before StartBackground (shared-port mode) or
// Start (standalone mode).  In standalone mode Start sets it implicitly.
func (s *Server) SetHandler(h edns.DNSHandler) {
	s.mu.Lock()
	s.handler = h
	s.mu.Unlock()
}

// SetRelayRecorder installs the stats sink for anonymized-relay exchanges.
// Must be called before StartBackground (shared-port mode) or Start
// (standalone mode).
func (s *Server) SetRelayRecorder(r RelayRecorder) {
	s.mu.Lock()
	s.relayStats = r
	s.mu.Unlock()
}

// StartBackground launches the key renewal loop without creating any
// listeners.  Used in shared-port mode where the shared Manager routes
// packets to the DNSCrypt Server instead of the Server owning its own
// UDP/TCP sockets.  The caller must ensure StartBackground is called
// before any packets are routed.
func (s *Server) StartBackground() {
	s.mu.Lock()
	s.started.Store(true)
	s.mu.Unlock()
	go s.renewalLoop()
}

// HasClientMagic reports whether data begins with a recognised DNSCrypt
// client magic prefix (any active cert's classical or PQ magic, or the
// PQ resumption magic).  Used by the shared-port dispatch loop to
// classify incoming datagrams before QUIC/DTLS/DTLCP detection.
func (s *Server) HasClientMagic(data []byte) bool {
	if len(data) < dnscryptcrypto.ClientMagicSize {
		return false
	}
	return s.hasClientMagic(data[:dnscryptcrypto.ClientMagicSize]) ||
		bytes.Equal(data[:dnscryptcrypto.PQResumeMagicLen], dnscryptcrypto.PQResumeMagic[:])
}

// RelayHandles reports whether data is an anonymized relay query and the
// relay is configured.  The shared-port classifier must consult it: the
// relay magic opens with 0xff×8, so demux's QUIC long-header rule (first
// byte ≥ 0xC0, ≥1200B) would otherwise swallow every large relay datagram —
// the PQ inner query rides exactly there — as an invalid QUIC Initial.
func (s *Server) RelayHandles(data []byte) bool {
	return s.relayHandles(data)
}

// Start begins listening for DNSCrypt queries on UDP and TCP.
// Start binds UDP and TCP listeners (standalone mode).
func (s *Server) Start(dnsHandler edns.DNSHandler) error {
	return s.start(dnsHandler, true, true)
}

// StartTCPOnly binds only the TCP listeners: the UDP side is served by the
// shared-port Manager (dnscrypt sharing a UDP port with QUIC-family
// protocols), but the DNSCrypt certificate fetch falls back from UDP to
// TCP whenever the response exceeds the query size — without a TCP listener
// on the dnscrypt port every certificate fetch dies and the whole protocol
// with it.  Call StartBackground first: this variant binds listeners only.
func (s *Server) StartTCPOnly(dnsHandler edns.DNSHandler) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.handler = dnsHandler
	var tcpAddrs []string
	var err error
	tcpAddrs, err = zdnsutil.ResolveBindAddrs("tcp", s.port)
	if err != nil {
		return fmt.Errorf("resolving TCP bind addresses: %w", err)
	}
	for _, addr := range tcpAddrs {
		tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			return fmt.Errorf("resolving TCP address %s: %w", addr, err)
		}
		listener, err := net.ListenTCP("tcp", tcpAddr)
		if err != nil {
			for _, l := range s.tcpListeners {
				_ = l.Close()
			}
			return fmt.Errorf("listening TCP on %s: %w", addr, err)
		}
		s.tcpListeners = append(s.tcpListeners, listener)
		go s.serveTCP(s.ctx, listener)
	}
	log.Infof("DNSCRYPT: listening on TCP %v", tcpAddrs)
	return nil
}

// StartUDPOnly binds only the UDP listeners: the TCP side is served by the
// shared-port Manager (dnscrypt sharing a TCP port with an HTTPS-anchored
// group).  Without a UDP listener on the dnscrypt port the protocol's
// primary datagram transport is dead — this is the mirror of StartTCPOnly.
// Call StartBackground first: this variant binds listeners only.
func (s *Server) StartUDPOnly(dnsHandler edns.DNSHandler) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.handler = dnsHandler
	udpAddrs, err := zdnsutil.ResolveBindAddrs("udp", s.port)
	if err != nil {
		return fmt.Errorf("resolving UDP bind addresses: %w", err)
	}
	for _, addr := range udpAddrs {
		uaddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			return fmt.Errorf("resolving UDP address %s: %w", addr, err)
		}
		conn, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			return fmt.Errorf("listening UDP on %s: %w", addr, err)
		}
		s.udpConns = append(s.udpConns, conn)
		go s.serveUDP(s.ctx, conn)
	}
	log.Infof("DNSCRYPT: listening on UDP %v", udpAddrs)
	return nil
}

func (s *Server) start(dnsHandler edns.DNSHandler, bindUDP, bindTCP bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started.Load() {
		return dnscryptcrypto.ErrServerAlreadyStarted
	}

	s.handler = dnsHandler
	s.started.Store(true)
	bound := false
	// A failed bind must clear the started flag or a retry reports
	// ErrServerAlreadyStarted until a full Shutdown.  Partial listeners are
	// closed by the error paths.
	defer func() {
		if !bound {
			s.started.Store(false)
		}
	}()

	var udpAddrs, tcpAddrs []string
	var err error
	if bindUDP {
		udpAddrs, err = zdnsutil.ResolveBindAddrs("udp", s.port)
		if err != nil {
			return fmt.Errorf("resolving UDP bind addresses: %w", err)
		}
	}
	for _, addr := range udpAddrs {
		uaddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			return fmt.Errorf("resolving UDP address %s: %w", addr, err)
		}
		conn, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			return fmt.Errorf("listening UDP on %s: %w", addr, err)
		}
		s.udpConns = append(s.udpConns, conn)
		go s.serveUDP(s.ctx, conn)
	}
	if bindUDP {
		log.Infof("DNSCRYPT: listening on UDP %v", udpAddrs)
	}

	if bindTCP {
		tcpAddrs, err = zdnsutil.ResolveBindAddrs("tcp", s.port)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			return fmt.Errorf("resolving TCP bind addresses: %w", err)
		}
	}
	for _, addr := range tcpAddrs {
		tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			for _, l := range s.tcpListeners {
				_ = l.Close()
			}
			return fmt.Errorf("resolving TCP address %s: %w", addr, err)
		}
		listener, err := net.ListenTCP("tcp", tcpAddr)
		if err != nil {
			for _, c := range s.udpConns {
				_ = c.Close()
			}
			for _, l := range s.tcpListeners {
				_ = l.Close()
			}
			return fmt.Errorf("listening TCP on %s: %w", addr, err)
		}
		s.tcpListeners = append(s.tcpListeners, listener)
		go s.serveTCP(s.ctx, listener)
	}
	if bindTCP {
		log.Infof("DNSCRYPT: listening on TCP %v", tcpAddrs)
	}

	log.Infof("DNSCRYPT: provider: %s", s.providerName)

	// Background key renewal: StartBackground owns it in shared mode; the
	// standalone Start variants spin it up here.
	go s.renewalLoop()
	bound = true

	return nil
}

// Shutdown gracefully stops the DNSCrypt server.
// The cancel and WaitGroup swap are performed under s.mu without
// releasing the lock, so serveUDP/serveTCP always see a consistent
// (cancelled ctx, correct wg) pair.  Any handler that reads s.wg
// after the swap sees the fresh WaitGroup and exits immediately
// because the context is already cancelled.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if !s.started.Load() {
		s.mu.Unlock()
		return dnscryptcrypto.ErrServerNotStarted
	}
	s.started.Store(false)

	close(s.rotateCh)

	for _, c := range s.udpConns {
		_ = c.Close()
	}
	for _, l := range s.tcpListeners {
		_ = l.Close()
	}
	for conn := range s.tcpConns {
		_ = conn.SetReadDeadline(time.Unix(1, 0))
	}
	// Cancel the context and swap the WaitGroup atomically under s.mu.
	// Handlers that read s.wg after this point see a fresh WaitGroup;
	// because the context is already cancelled, they return immediately
	// rather than joining a WaitGroup that will never be waited on.
	s.cancel(errors.New("dnscrypt server shutdown"))
	prevWg := s.wg
	s.wg = &sync.WaitGroup{}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer zdnsutil.HandlePanic("DNSCrypt shutdown wait")
		prevWg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}

	// Relay forwarding sockets are parked between exchanges — close them
	// once no exchange can still hold one.
	if s.relay != nil {
		s.relay.sockets.closeAll()
	}

	return nil
}

// publishKeys stores the current keys+sharedKeyCache view.  Must be called
// under s.mu (write) after any mutation of s.keys or s.sharedKeyCache.
func (s *Server) publishKeys() {
	s.keySnapshot.Store(&keySnapshot{keys: s.keys, sharedKeyCache: s.sharedKeyCache})
}

func (s *Server) serveDNS(ctx context.Context, rw responseWriter, m *dns.Msg, protocol string) error {
	if m == nil || len(m.Question) != 1 || m.Response {
		return dnscryptcrypto.ErrInvalidQuery
	}
	if log.IsDebug() {
		log.Debugf("DNSCRYPT: handling query for %s from %s", m.Question[0].Header().Name, rw.RemoteAddr())
	}

	clientIP := zdnsutil.ClientIPFromAddr(rw.RemoteAddr())
	// IsSecure rides every encrypted listener's RequestMeta (handler.Context
	// documents the contract): it gates EDNS response padding — without it
	// DNSCrypt responses take the plaintext-transport padding policy.
	resp := s.handler.ServeDNS(m, &edns.RequestMeta{ClientIP: clientIP, IsSecure: true, Protocol: protocol})
	if resp == m { //nolint:revive // identity guard: ServeDNS must never return the request
		resp = nil
	}
	if resp == nil {
		return nil
	}
	defer pool.DefaultMessage.Put(resp)
	return rw.WriteMsg(ctx, resp)
}

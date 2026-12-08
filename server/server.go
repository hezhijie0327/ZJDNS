// Package server provides the core DNS server: lifecycle management,
// dependency wiring, and background task scheduling.
package server

import (
	"context"
	"errors"
	_ "expvar" // /debug/vars: runtime MemStats for RSS diagnosis (served only when pprof is enabled)
	"fmt"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // G108: pprof is off unless configured
	"os"
	"runtime"
	"strings"
	"sync"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/statestore"
	"zjdns/server/handler"
	odohsvc "zjdns/server/protocol/odoh"
	"zjdns/server/protocol/shared"
	"zjdns/server/protocol/tls"
	"zjdns/server/resolver"
	transport "zjdns/server/transport"
	"zjdns/zone"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"golang.org/x/sync/errgroup"

	zdnsutil "zjdns/internal/dnsutil"

	serverdnscrypt "zjdns/server/protocol/dnscrypt"
	serverplain "zjdns/server/protocol/plain"
	servertlcp "zjdns/server/protocol/tlcp"
)

// Server orchestrates the DNS server lifecycle: dependency wiring, protocol
// listener startup/shutdown, and background task scheduling.
type Server struct {
	config      *config.ServerConfig
	handler     *handler.Handler
	queryClient *transport.Stack
	dnsResolver *resolver.Resolver

	// Shared collaborators owned here (NOT re-exposed through Handler):
	// background tasks in tasks.go read them directly.
	cacheStore        cache.Store
	ednsHandler       *edns.Handler
	prober            handler.LatencyProber
	prefetchCooldown  *handler.PrefetchCooldown
	cacheRefreshGroup *errgroup.Group

	// stateStore is the unified multi-namespace state file
	// (features.state_file) with the per-module namespace views in stateNS;
	// nil/zero in legacy per-module state-file mode.  Owned here — the
	// state maintenance compacts it and the shutdown drains and closes it.
	stateStore *statestore.Store
	stateNS    unifiedNS

	tls        *tls.Server
	tlcpServer *servertlcp.Server
	// odoh is the shared oDoH (RFC 9230) service — built once when any
	// family is configured, injected into the TLS server (TLS + QUIC
	// families and the standalone listener) and the HTTP-over-TLCP server
	// (TLCP family middleware).
	odoh            *odohsvc.Service
	dnscryptServer  *serverdnscrypt.Server
	plain           *serverplain.Server
	sharedManager   *shared.Mux
	pprofServers    []*http.Server
	shutdown        chan struct{}
	shutdownOnce    sync.Once // guards close(shutdown) — a second shutdownServer call would double-close
	ctx             context.Context
	cancel          context.CancelCauseFunc
	backgroundGroup *errgroup.Group
	backgroundCtx   context.Context
}

// New creates a fully-wired Server from the given configuration.  Database
// setup, cache, zone rules, the resolver, the middleware chain, and all
// protocol listeners are constructed and connected.
func New(cfg *config.ServerConfig) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	backgroundGroup, backgroundCtx := errgroup.WithContext(ctx)
	cacheRefreshGroup, cacheRefreshCtx := errgroup.WithContext(ctx)
	cacheRefreshGroup.SetLimit(config.DefaultCacheRefreshConcurrency)

	s := &Server{
		config:          cfg,
		ctx:             ctx,
		cancel:          cancel,
		shutdown:        make(chan struct{}),
		backgroundGroup: backgroundGroup,
		backgroundCtx:   backgroundCtx,
	}

	// Unified multi-namespace state (features.state_file): opened before the
	// module constructions so the disk tiers warm from the namespaces.
	s.initUnifiedState(cfg)

	// Two-tier cache: the state file IS the persistence — its namespace
	// views are warmed inside cache.New (nil views = memory-only).
	cacheStore := cache.New(
		cfg.Server.Features.Cache.Entries.Limit, cfg.Server.Features.Cache.Latency.Limit,
		s.stateNS.cache, s.stateNS.latency,
	)
	zoneEvaluator := zone.New()

	// The EDNS handler parses ECS/cookie options and auto-detects the
	// host's ECS subnets.
	ednsH, err := edns.NewHandler(cfg.Server.Features.ECS)
	if err != nil {
		cancel(err)
		return nil, fmt.Errorf("EDNS handler init: %w", err)
	}

	rulesetEngine, err := s.initZoneAndRulesets(cfg, cacheStore, zoneEvaluator)
	if err != nil {
		cancel(err)
		return nil, err
	}

	queryClient := s.initQueryClient(cfg)

	dnsResolver, err := s.initDNSResolver(cfg, queryClient, ednsH, cacheStore, rulesetEngine)
	if err != nil {
		cancel(err)
		return nil, fmt.Errorf("resolver init: %w", err)
	}
	s.dnsResolver = dnsResolver

	s.warmUpConnections(cfg, queryClient)

	h, err := s.initHandler(cfg, cacheStore, ednsH, zoneEvaluator, dnsResolver, rulesetEngine, cacheRefreshGroup, cacheRefreshCtx, backgroundCtx)
	if err != nil {
		cancel(err)
		return nil, fmt.Errorf("handler init: %w", err)
	}

	s.handler = h

	if err := s.initProtocolListeners(cfg, h); err != nil {
		cancel(err)
		return nil, err
	}

	s.initPprof(cfg)

	s.startBackgroundTasks()

	return s, nil
}

func (s *Server) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	return s.handler.ServeDNS(req, meta)
}

// Start runs the DNS server and blocks until shutdown is triggered.
func (s *Server) Start() error {
	log.Infof("SERVER: starting DNS server")
	if s.handler.IsClosed() {
		// Same cleanup path as the runtime error branch below: New() already
		// started the background tasks, and skipping shutdownServer loses the
		// cache flush and leaves the query client's pools open while main
		// exits.  Safe before any listener start — every field shutdownServer
		// touches is either non-nil by construction (plain, handler, groups)
		// or nil-guarded.
		s.shutdownServer()
		return errors.New("server is closed")
	}

	// Set DoH message acceptance function globally before any protocol
	// servers start — it is a global, so it must be set exactly once.
	dnshttp.MsgAcceptFunc = zdnsutil.ServerDOHMsgAccept

	errChan := make(chan error, 1)
	serverCtx, serverCancel := context.WithCancelCause(s.ctx)
	defer serverCancel(errors.New("server startup completed"))

	s.displayInfo()

	g, ctx := errgroup.WithContext(serverCtx)

	if err := s.plain.Start(g, ctx,
		dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) { s.handleDNSRequest(w, r) }),
		s.handler,
	); err != nil {
		// A partial plain start may have launched goroutines on g — they exit
		// via the context cancel shutdownServer performs.  Returning without
		// it would leave the background groups and pooled connections open.
		s.shutdownServer()
		return err
	}

	if s.tls != nil {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("Secure DNS server")
			err := s.tls.Start()
			if err != nil {
				return fmt.Errorf("secure DNS startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	if s.dnscryptServer != nil {
		proto := legacyProtocolOf(s.config)
		sharedDNSCrypt := (proto.DNSCrypt != "" && proto.DNSCrypt == proto.HTTPS.Port) ||
			(proto.DNSCrypt != "" && (proto.DNSCrypt == proto.QUIC ||
				proto.DNSCrypt == proto.HTTP3.Port ||
				proto.DNSCrypt == proto.DTLS ||
				proto.DNSCrypt == proto.DTLCP))
		// UDP-shared but not TCP-shared: the shared Manager serves the UDP
		// side, but the certificate fetch falls back from UDP to TCP on the
		// dnscrypt port — bind a TCP-only listener there (the HTTPS-anchored
		// shared TCP group owns the port only when dnscrypt sits on the
		// HTTPS port).
		udpSharedOnly := proto.DNSCrypt != "" && proto.DNSCrypt != proto.HTTPS.Port &&
			(proto.DNSCrypt == proto.QUIC ||
				proto.DNSCrypt == proto.HTTP3.Port ||
				proto.DNSCrypt == proto.DTLS ||
				proto.DNSCrypt == proto.DTLCP)
		switch {
		case udpSharedOnly:
			// UDP-shared without the HTTPS TCP group: the Manager serves
			// the UDP side, but the certificate fetch falls back from UDP
			// to TCP on the dnscrypt port — bind a TCP-only listener.
			s.dnscryptServer.SetHandler(s)
			s.dnscryptServer.StartBackground()
			g.Go(func() error {
				defer zdnsutil.HandlePanic("DNSCrypt TCP server")
				if err := s.dnscryptServer.StartTCPOnly(s); err != nil {
					return fmt.Errorf("DNSCrypt TCP startup: %w", err)
				}
				<-ctx.Done()
				return nil
			})
		case sharedDNSCrypt:
			// Shared-port mode: the shared Manager routes UDP packets to
			// the DNSCrypt server; only start the key renewal loop.
			s.dnscryptServer.SetHandler(s)
			s.dnscryptServer.StartBackground()
		default:
			g.Go(func() error {
				defer zdnsutil.HandlePanic("DNSCrypt server")
				if err := s.dnscryptServer.Start(s); err != nil {
					return fmt.Errorf("DNSCrypt startup: %w", err)
				}
				<-ctx.Done()
				return nil
			})
		}
	}

	if s.sharedManager != nil {
		if err := s.sharedManager.Start(); err != nil {
			// plain is already listening at this point — returning without
			// the cleanup path would leave its listeners, the background
			// groups and the shared-port state running while main exits.
			s.shutdownServer()
			return fmt.Errorf("shared port startup: %w", err)
		}
	}

	if s.tlcpServer != nil {
		g.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP server")
			if err := s.tlcpServer.Start(s); err != nil {
				return fmt.Errorf("TLCP startup: %w", err)
			}
			<-ctx.Done()
			return nil
		})
	}

	// Pprof must be registered AFTER all error-returning init calls above.
	// If plain.Start() or other inits fail, Start() returns before the
	// coordinator goroutine calls g.Wait(), and the pprof goroutine would
	// be orphaned in the errgroup.
	if len(s.pprofServers) > 0 {
		// Aggregated one-line startup log, matching the protocol listeners
		// (PLAIN/DNSCRYPT print all bound addresses in a single line).
		addrs := make([]string, 0, len(s.pprofServers))
		for _, p := range s.pprofServers {
			addrs = append(addrs, p.Addr)
		}
		log.Infof("PPROF: pprof server started on %s", strings.Join(addrs, " "))
		for _, p := range s.pprofServers {
			g.Go(func() error {
				defer zdnsutil.HandlePanic("pprof server")
				err := p.ListenAndServe()

				if err != nil && err != http.ErrServerClosed {
					// Optional diagnostics listener: a bind failure (port in
					// use) must not take the DNS server down — log and keep
					// serving.
					log.Warnf("PPROF: pprof listener on %s failed: %v", p.Addr, err)
				}
				<-ctx.Done()
				return nil
			})
		}
	}

	go func() {
		defer zdnsutil.HandlePanic("Server coordinator")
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
			// A runtime protocol error must take the same cleanup path as
			// the signal handler — skipping it loses the cache flush and
			// leaves listeners and background groups running while main
			// exits.
			s.shutdownServer()
			return err
		}
	}

	<-s.shutdown
	return nil
}

func (s *Server) displayInfo() {
	up := s.dnsResolver.UpstreamServers()

	if len(up) == 0 {
		// Recursion is explicit-only — an empty upstream list resolves to
		// SERVFAIL, not implicit recursion.
		log.Warnf("SERVER: no upstream servers configured")
		return
	}

	for _, server := range up {
		s.logServer("UPSTREAM", server)
	}
	log.Infof("UPSTREAM: %d servers", len(up))
	s.displayExtras()
}

func (s *Server) logServer(role string, server *config.UpstreamServer) {
	if server.IsRecursive() {
		info := "built-in recursive"
		if server.Address != "" {
			info = server.Address
		}
		if len(server.Match) > 0 {
			info += fmt.Sprintf(" [CIDR match: %v]", server.Match)
		}
		log.Infof("%s: %s", role, info)
		return
	}
	protocol := strings.ToUpper(server.Protocol)
	if protocol == "" {
		protocol = "UDP"
	}
	info := fmt.Sprintf("%s (%s)", server.Address, protocol)
	if server.SkipTLSVerify && config.IsSecureProtocol(strings.ToLower(server.Protocol)) &&
		server.Protocol != config.ProtoDNSCrypt && server.Protocol != config.ProtoDNSCryptTCP {
		info += " [Skip TLS verification]"
	}
	if len(server.Match) > 0 {
		info += fmt.Sprintf(" [CIDR match: %v]", server.Match)
	}
	log.Infof("%s: %s", role, info)
}

func (s *Server) displayExtras() {
	if s.tls != nil {
		if runtime.GOOS == "linux" {
			ktlsTX, ktlsRX := false, false
			if s.config.Server.Features.KTLS != nil {
				ktlsTX, ktlsRX = s.config.Server.Features.KTLS.KernelTX, s.config.Server.Features.KTLS.KernelRX
			}
			if _, err := os.Stat("/sys/module/tls"); err == nil {
				log.Infof("TLS: kTLS available, TX=%t RX=%t", ktlsTX, ktlsRX)
				// RX offload depends on NIC driver support (ethtool kernel-tls-rx
				// offload) — far rarer than TX; most NICs fall back to kernel
				// crypto, losing the offload benefit while keeping the config.
				if ktlsRX {
					log.Warnf("TLS: kTLS RX offload enabled — most NICs lack kernel-tls-rx support, keep it off unless ethtool -k confirms the NIC does")
				}
			} else {
				log.Infof("TLS: kTLS unavailable (load with: modprobe tls)")
			}
		}
	}
}

// Package server provides the core DNS server: lifecycle management,
// dependency wiring, and background task scheduling.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	"zjdns/server/protocol"
	"zjdns/server/protocol/shared"
	"zjdns/server/protocol/tls"
	"zjdns/server/resolver"
	"zjdns/zone"

	odohsvc "zjdns/server/protocol/odoh"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"golang.org/x/sync/errgroup"

	zdnsutil "zjdns/internal/dnsutil"

	serverdnscrypt "zjdns/server/protocol/dnscrypt"
	jsonapisvc "zjdns/server/protocol/jsonapi"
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
	// odoh is the shared ODoH (RFC 9230) service — built once when any
	// family is configured, injected into the TLS server (TLS + QUIC
	// families) and the HTTP-over-TLCP server (TLCP family middleware).
	// odohStandalone is the TLS family's first-class listener for when it
	// does not ride a DoH listener.
	odoh           *odohsvc.Service
	odohStandalone *odohsvc.Standalone
	// jsonapi is the DNS-over-HTTPS JSON API service (the `json` rider and
	// the standalone `json` listener) — built once from the listeners
	// table and registered in the rider registry; its middlewares ride the
	// DoH, DoH3 and HTTP-over-TLCP handlers.  A family without the rider
	// reports disabled.  jsonStandalone is the dedicated TLS listener
	// (tls.StandaloneHTTPS) when a standalone entry is configured.
	jsonapi         *jsonapisvc.Service
	jsonStandalone  *tls.StandaloneHTTPS
	dnscryptServer  *serverdnscrypt.Server
	plain           *serverplain.Server
	sharedManager   *shared.Mux
	pprofServers    []*http.Server
	shutdown        chan struct{}
	shutdownOnce    sync.Once // guards close(shutdown) — a second shutdownServer call would double-close
	listeners       []protocol.Listener
	supervisor      *protocol.Supervisor
	ctx             context.Context
	cancel          context.CancelCauseFunc
	backgroundGroup *errgroup.Group
	backgroundCtx   context.Context
}

// New creates a fully-wired Server from the given configuration.  Database
// setup, cache, zone rules, the resolver, the middleware chain, and all
// protocol listeners are constructed and connected.
func New(cfg *config.ServerConfig) (srv *Server, err error) {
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

	// Relay policy diagnostics: allow entries that silently override deny
	// under the allow-wins semantics (the ACL's startup warning twin).
	warnRelayOverlaps(cfg)

	// Unified multi-namespace state (features.state_file): opened before the
	// module constructions so the disk tiers warm from the namespaces.
	s.initUnifiedState(cfg)
	// Any init failure below must release the state store — its file handle
	// and async writer would otherwise leak on every failed New().
	defer func() {
		if err != nil && s.stateStore != nil {
			s.closeUnifiedState()
		}
	}()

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
	// ECS auto-detection leaves through the upstreams' outbound proxy, so
	// the detected egress is the one the queries really leave from.
	if dial := queryClient.ProxyDial(cfg.Upstream); dial != nil {
		ednsH.SetDetectDial(dial.DialContext)
	}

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

	// pprof BEFORE the listener assembly: buildListeners (inside
	// initProtocolListeners) snapshots the adapter list, so a pprofServers
	// construction after that point would never reach the Supervisor —
	// cf534eed reordered the assembly and silently dropped the pprof
	// listener (the adapter was built but never started).
	s.initPprof(cfg)

	if err := s.initProtocolListeners(cfg, h); err != nil {
		cancel(err)
		return nil, err
	}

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

	serverCtx, serverCancel := context.WithCancelCause(s.ctx)
	defer serverCancel(errors.New("server startup completed"))
	// The Supervisor owns the listener lifecycle: start in registration
	// order, first fatal error tears everything down, shutdown walks the
	// explicit priority table (shared before tls — see protocol_adapters).
	s.displayInfo()
	s.supervisor = protocol.NewSupervisor(s.listeners, shutdownPriority)
	if err := s.supervisor.Start(serverCtx); err != nil {
		// A runtime listener error takes the same cleanup path as the
		// signal handler — skipping it loses the cache flush and leaves
		// listeners and background groups running while main exits.
		s.shutdownServer()
		return err
	}

	<-s.shutdown
	return nil
}

// displayInfo logs the configured upstreams at startup.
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
	protoName := strings.ToUpper(server.Protocol)
	if protoName == "" {
		protoName = "UDP"
	}
	info := fmt.Sprintf("%s (%s)", server.Address, protoName)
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

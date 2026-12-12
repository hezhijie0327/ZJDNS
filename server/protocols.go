package server

import (
	_ "expvar" // /debug/vars: runtime MemStats for RSS diagnosis (served only when pprof is enabled)
	"fmt"
	"net"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // G108: pprof is off unless configured
	"slices"
	"sort"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/handler"
	"zjdns/server/protocol"
	"zjdns/server/protocol/odoh"
	"zjdns/server/protocol/shared"
	"zjdns/server/protocol/tls"

	zdnsutil "zjdns/internal/dnsutil"

	serverdnscrypt "zjdns/server/protocol/dnscrypt"
	serverplain "zjdns/server/protocol/plain"
	servertlcp "zjdns/server/protocol/tlcp"
)

// portGroup is one bound socket and the listeners resolving onto it.
type portGroup struct {
	socket string
	port   string
	protos []string
}

// portTopology derives the socket/port layout from the declarative
// listener table: group key = "<socket>:<port>".  Load validation
// (config.pairShares) guarantees every ≥2-member group is a legal demux
// topology, so assembly treats membership alone as "the shared Mux owns
// the bind" — no second sharing table exists.
type portTopology struct {
	cfg    *config.ServerConfig
	groups map[string]*portGroup
}

// dnsCryptWiring is the dnscrypt listener's demux participation, decided
// once at assembly.  The shared Mux routes the shared sides; a UDP-only
// share leaves TCP to a standalone TCP-only bind (the certificate fetch
// falls back from UDP to TCP on the dnscrypt port).
type dnsCryptWiring struct {
	tcpShared bool
	udpShared bool
}

// udpSharedOnly reports the TCP-only-bind state.
func (w dnsCryptWiring) udpSharedOnly() bool { return w.udpShared && !w.tcpShared }

// anyShared reports whether the Mux owns either side.
func (w dnsCryptWiring) anyShared() bool { return w.tcpShared || w.udpShared }

// listenerTopology derives the topology.  A listener contributes once per
// socket it binds (DNSCrypt feeds both the UDP and TCP groups).
func listenerTopology(cfg *config.ServerConfig) *portTopology {
	t := &portTopology{cfg: cfg, groups: map[string]*portGroup{}}
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := config.Protocol(l.Proto)
		if !ok || !d.Listener {
			continue
		}
		port := cfg.ListenerPort(l.Proto)
		for _, socket := range d.Sockets {
			key := socket + ":" + port
			g := t.groups[key]
			if g == nil {
				g = &portGroup{socket: socket, port: port}
				t.groups[key] = g
			}
			g.protos = append(g.protos, l.Proto)
		}
	}
	return t
}

// groupOf returns the socket group proto resolves onto (nil = proto not
// configured on that socket).
func (t *portTopology) groupOf(proto, socket string) *portGroup {
	port := t.cfg.ListenerPort(proto)
	if port == "" {
		return nil
	}
	return t.groups[socket+":"+port]
}

// isShared reports whether proto shares its bound port on socket with at
// least one other listener — the demux Mux owns the bind in that case,
// and the protocol's standalone listener skips it.
func (t *portTopology) isShared(proto, socket string) bool {
	g := t.groupOf(proto, socket)
	return g != nil && len(g.protos) > 1
}

// sharedGroups returns the ≥2-member groups on one socket, ordered by port
// for deterministic wiring.
func (t *portTopology) sharedGroups(socket string) []*portGroup {
	var out []*portGroup
	for _, g := range t.groups {
		if g.socket == socket && len(g.protos) > 1 {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].port < out[j].port })
	return out
}

// initProtocolListeners creates and wires all protocol servers (TLS, TLCP,
// DNSCrypt, Plain) into the Server struct.  The first error is returned and
// fails New() — a configured protocol that cannot initialise (bad
// certificate, invalid port) is a configuration error, not something to
// silently skip.
//
// Everything derives from the declarative listener table through the port
// topology: which listeners exist, which sockets they bind, which ports
// demux (≥2 members = the Mux owns the bind and every member's standalone
// listener skips it — the Skip flags are construction parameters, decided
// here once).
func (s *Server) initProtocolListeners(cfg *config.ServerConfig, h *handler.Handler) error {
	topo := listenerTopology(cfg)

	// Parse the trusted-proxy list once for all HTTP-based listeners (DoH,
	// DoH3, HTTPTLCP).  Load-time validation already rejects bad entries.
	trustedProxies, err := cfg.Server.ParsedTrustedProxies()
	if err != nil {
		return fmt.Errorf("parse trusted proxies: %w", err)
	}
	if len(trustedProxies) > 0 {
		log.Infof("CONFIG: trusted proxies enabled for HTTP listeners (DoH/DoH3/HTTPTLCP): %d network(s)", len(trustedProxies))
	}

	httpsL := cfg.Listener(config.ProtoHTTPS)
	http3L := cfg.Listener(config.ProtoHTTP3)
	httpTLCP := cfg.Listener(config.ProtoHTTPTLCP)

	// The oDoH service is built once and injected into every transport
	// that routes one of its families: the TLS server (TLS + QUIC
	// families) and the HTTP-over-TLCP server (TLCP family), all as plain
	// HTTP middlewares/handlers; the standalone TLS-family listener is a
	// first-class Listener in the odoh package.
	odohTLS := odohTLSFamily(cfg)
	odohQUIC := odohRiderFamily(cfg, http3L)
	odohTLCPFam := odohRiderFamily(cfg, httpTLCP)
	if odohTLS.Port != "" || odohQUIC.Port != "" || odohTLCPFam.Port != "" {
		s.odoh, err = odoh.New(h, trustedProxies, &odoh.Config{
			TLS:           odohTLS,
			QUIC:          odohQUIC,
			TLCP:          odohTLCPFam,
			KeySeed:       cfg.Server.Certificate.ODOH.KeySeed,
			RotatePeriod:  odohRotationPeriod(cfg.Server.Certificate.ODOH.KeyRotationPeriod),
			RotateOverlap: parseODoHDuration(cfg.Server.Certificate.ODOH.KeyRotationOverlap),
		})
		if err != nil {
			return fmt.Errorf("oDoH service init: %w", err)
		}
	}

	// Rider mounts resolve through the wiring's local rider registry — one
	// entry per rider service; each HTTP-family listener entry's riders[]
	// drives the family mounts (descriptor AcceptsRiders pre-validated the
	// names, MountRiders rejects duplicates and unknowns).
	riders := map[string]protocol.Rider{}
	if s.odoh != nil {
		riders[config.RiderODOH] = s.odoh.AsRider()
	}
	mountRiders := func(l *config.ListenerConfig, family string) ([]func(http.Handler) http.Handler, error) {
		if l == nil {
			return nil, nil
		}
		return protocol.MountRiders(riders, l, family)
	}
	dohRiders, err := mountRiders(httpsL, config.ProtoHTTPS)
	if err != nil {
		return err
	}
	h3Riders, err := mountRiders(http3L, config.ProtoHTTP3)
	if err != nil {
		return err
	}

	if cfg.Server.Certificate.TLS.IsEnabled() {
		tlsCfg := tls.Config{
			TLSPort:       cfg.ListenerPort(config.ProtoTLS),
			QUICPort:      cfg.ListenerPort(config.ProtoQUIC),
			DTLSPort:      cfg.ListenerPort(config.ProtoDTLS),
			HTTPSPort:     cfg.ListenerPort(config.ProtoHTTPS),
			HTTP3Port:     cfg.ListenerPort(config.ProtoHTTP3),
			HTTPSEndpoint: listenerEndpoint(httpsL),
			HTTP3Endpoint: listenerEndpoint(http3L),

			// The rider middlewares are plain http middlewares — the tls
			// server never sees the services behind them.
			DOHRiders: dohRiders,
			H3Riders:  h3Riders,

			SelfSigned: cfg.Server.Certificate.TLS.SelfSigned,
			CertFile:   cfg.Server.Certificate.TLS.CertFile,
			KeyFile:    cfg.Server.Certificate.TLS.KeyFile,
			Domain:     cfg.Server.Certificate.Domain,

			TrustedProxies: trustedProxies,

			// A shared port belongs to the demux Mux — a standalone bind
			// would EADDRINUSE and tear down the server errgroup.
			SkipHTTPS: topo.isShared(config.ProtoHTTPS, config.SocketTCP),
			SkipDOT:   topo.isShared(config.ProtoTLS, config.SocketTCP),
			SkipDTLS:  topo.isShared(config.ProtoDTLS, config.SocketUDP),
			SkipDOQ:   topo.isShared(config.ProtoQUIC, config.SocketUDP),
			SkipHTTP3: topo.isShared(config.ProtoHTTP3, config.SocketUDP),
		}
		if cfg.Server.Features.KTLS != nil {
			tlsCfg.KTLS = &tls.KTLSSettings{KernelTX: cfg.Server.Features.KTLS.KernelTX, KernelRX: cfg.Server.Features.KTLS.KernelRX}
		}
		// The oDoH family logs live with the wiring — the only place that
		// sees all three transports at once.
		if st := s.odoh.TLSStatus(); st.Enabled && st.ViaDOH {
			log.Infof("TLS: oDoH served on the DoH listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		if st := s.odoh.QUICStatus(); st.Enabled {
			log.Infof("TLS: oDoH3 served on the DoH3 listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		tlsSrv, err := tls.New(h, &tlsCfg)
		if err != nil {
			return fmt.Errorf("TLS server init: %w", err)
		}
		s.tls = tlsSrv
		// Standalone TLS-family site: a dedicated eTLS listener fed the
		// service's handler — built after the tls server, whose config it
		// clones.
		if st := s.odoh.TLSStatus(); st.Enabled && !st.ViaDOH {
			s.odohStandalone = odoh.NewStandalone(st.Port, s.odoh.StandaloneHandler(), tlsSrv.ETLSConfigForDOH())
		}
	}

	// Create the TLCP server before the shared Manager so that TLCP-side
	// handlers can be wired into the shared config.
	if cfg.Server.Certificate.TLCP.IsEnabled() && (cfg.ListenerPort(config.ProtoTLCP) != "" || cfg.ListenerPort(config.ProtoHTTPTLCP) != "" || cfg.ListenerPort(config.ProtoDTLCP) != "") {
		if st := s.odoh.TLCPStatus(); st.Enabled {
			log.Infof("TLCP: oDoH served on the DoH-TLCP listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		tlcpRiders, rerr := mountRiders(httpTLCP, config.ProtoHTTPTLCP)
		if rerr != nil {
			return rerr
		}
		tlcpSrv, err := servertlcp.New(&servertlcp.Options{
			Certificate: &cfg.Server.Certificate.TLCP,
			Domain:      cfg.Server.Certificate.Domain,
			DOTPort:     cfg.ListenerPort(config.ProtoTLCP),
			DOHPort:     cfg.ListenerPort(config.ProtoHTTPTLCP),
			DOHEndpoint: listenerEndpoint(httpTLCP),
			DTLCPPort:   cfg.ListenerPort(config.ProtoDTLCP),
			// The odoh TLCP family rides the DoH-TLCP listener: the TLCP
			// server wraps its DoH handler with the registry-resolved
			// rider middlewares.
			TLCPRiders:     tlcpRiders,
			TrustedProxies: trustedProxies,
			// Skip flags are construction inputs — the same port-topology
			// rule as the tls server's Skip flags.
			SkipDOT:   topo.isShared(config.ProtoTLCP, config.SocketTCP),
			SkipDOH:   topo.isShared(config.ProtoHTTPTLCP, config.SocketTCP),
			SkipDTLCP: topo.isShared(config.ProtoDTLCP, config.SocketUDP),
		})
		if err != nil {
			return fmt.Errorf("TLCP server init: %w", err)
		}
		s.tlcpServer = tlcpSrv
	}

	// Create the DNSCrypt server BEFORE the shared Manager so that its
	// callbacks can be wired into the shared config.
	if dnscryptL := cfg.Listener(config.ProtoDNSCrypt); dnscryptL != nil {
		providerName := cfg.Server.Certificate.DNSCrypt.ProviderName(cfg.Server.Certificate.Domain)
		// The anonymized rider adds the relay role (mode relay/dual; the
		// riderless listener is a pure target).  The unified state file
		// keeps the identity + cert windows in its dnscrypt namespace (nil
		// namespace = identity re-minted per run).
		relayPolicy := (*config.RelayPolicy)(nil)
		relayMode := ""
		if m := dnscryptL.Rider(config.RiderAnonymized); m != nil {
			// Mounting the rider IS the enable switch: an omitted relay{}
			// block compiles the default policy (443-only targets, public
			// only) — same as the odoh rider.
			relayPolicy = m.Relay
			if relayPolicy == nil {
				relayPolicy = &config.RelayPolicy{}
			}
			relayMode = m.Mode
			if m.Mode == "relay" {
				log.Infof("DNSCRYPT: anonymized relay served on the dnscrypt listener (port %s, mode relay) — regular queries refused", cfg.ListenerPort(config.ProtoDNSCrypt))
			} else {
				log.Infof("DNSCRYPT: anonymized relay served on the dnscrypt listener (port %s, mode dual, target ports %v)", cfg.ListenerPort(config.ProtoDNSCrypt), relayPortList(relayPolicy))
			}
		}
		dnscryptSrv, err := serverdnscrypt.New(&cfg.Server.Certificate.DNSCrypt, relayPolicy, relayMode, cfg.ListenerPort(config.ProtoDNSCrypt), providerName, s.stateNS.dnscrypt)
		if err != nil {
			return fmt.Errorf("DNSCrypt server init: %w", err)
		}
		s.dnscryptServer = dnscryptSrv
	}

	// Build the shared-port Mux now that the protocol servers exist: one
	// TCP group per shared TCP port (the HTTPS-anchored 443 record-layer
	// demux, the DoT/TLCP DoT record demux), one UDP group per shared UDP
	// port (first-datagram demux).
	tcpGroups := topo.sharedGroups(config.SocketTCP)
	udpGroups := topo.sharedGroups(config.SocketUDP)
	if len(tcpGroups) > 0 || len(udpGroups) > 0 {
		sharedCfg := shared.Config{}
		// Build TCP groups.
		wrapConn := func(c net.Conn, nextProtos []string) net.Conn {
			if s.tlcpServer != nil {
				return s.tlcpServer.WrapTLCPConn(c, nextProtos)
			}
			return c
		}
		for _, g := range tcpGroups {
			switch {
			case slices.Contains(g.protos, config.ProtoHTTPS):
				// The HTTPS-anchored group: DoH + (HTTPoverTLCP |
				// DNSCrypt) record/length-prefix demux.
				group := shared.TCPGroup{
					Port:       g.port,
					TLSCfg:     s.tls.ETLSConfigForDOH(),
					NextProtos: config.NextProtoDOH,
					DOHHandler: s.tls.DOHHandler(),
					WrapConn:   wrapConn,
				}
				if slices.Contains(g.protos, config.ProtoHTTPTLCP) {
					// The mux serves HTTPoverTLCP on this port — the
					// standalone DoH-TLCP listener would EADDRINUSE.  The
					// descriptor admits HTTPoverTLCP only alongside
					// HTTPS, so group membership already implies its
					// configured port IS this group's port: attaching it
					// on a port mismatch would serve TLCP-record
					// connections with a handler configured for a
					// different port (and wire it even when HTTPTLCP was
					// never configured at all).
					group.DOHTLCP = http.HandlerFunc(s.tlcpServer.ServeDOH)
					group.DOHConnContext = servertlcp.StashConn
				}
				if slices.Contains(g.protos, config.ProtoDNSCrypt) {
					group.ServeDNSCryptTCP = s.dnscryptServer.HandleSharedTCPConn
				}
				sharedCfg.TCPGroups = append(sharedCfg.TCPGroups, group)
			case slices.Contains(g.protos, config.ProtoTLS):
				// The DoT + TLCP DoT record demux.
				sharedCfg.TCPGroups = append(sharedCfg.TCPGroups, shared.TCPGroup{
					Port:       g.port,
					TLSCfg:     s.tls.ETLSConfigForDOH(),
					NextProtos: config.NextProtoDOT,
					DOTHandler: s.tls.HandleDOTFromListener,
					DOTTLCP:    s.tlcpServer.ServeDOT,
					WrapConn:   wrapConn,
				})
			}
		}
		for _, g := range udpGroups {
			group := shared.UDPGroup{Port: g.port}
			if slices.Contains(g.protos, config.ProtoQUIC) {
				group.DOQHandler = s.tls.HandleDOQFromPacketConn
			}
			if slices.Contains(g.protos, config.ProtoDTLS) {
				group.DTLSHandler = s.tls.HandleDTLSFromPacketListener
			}
			if slices.Contains(g.protos, config.ProtoDTLCP) {
				// The mux serves DTLCP on this UDP port — the TLCP server
				// skipped the standalone bind at construction.
				group.ServeDTLCP = s.tlcpServer.ServeDTLCPClient
			}
			if slices.Contains(g.protos, config.ProtoDNSCrypt) {
				group.ServeDNSCrypt = s.dnscryptServer.HandleSharedUDPPacket
				group.ServeDNSCryptSaturated = s.dnscryptServer.HandleSharedUDPPacketSaturated
				group.ClassifyDNSCrypt = func(data []byte) string {
					if s.dnscryptServer.HasClientMagic(data) {
						return "dnscrypt"
					}
					return ""
				}
			}
			if slices.Contains(g.protos, config.ProtoHTTP3) {
				group.HTTP3Handler = s.tls.HandleHTTP3FromPacketConn
			}
			sharedCfg.UDPGroups = append(sharedCfg.UDPGroups, group)
		}
		s.sharedManager = shared.New(s, &sharedCfg)
	}

	dc := dnsCryptWiring{
		tcpShared: topo.isShared(config.ProtoDNSCrypt, config.SocketTCP),
		udpShared: topo.isShared(config.ProtoDNSCrypt, config.SocketUDP),
	}
	s.plain = serverplain.New(cfg)
	s.listeners = s.buildListeners(dc)
	return nil
}

// initPprof starts the optional pprof HTTP listener on all interfaces.
func (s *Server) initPprof(cfg *config.ServerConfig) {
	if cfg.Server.Pprof == "" {
		return
	}
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", cfg.Server.Pprof)
	if err != nil {
		log.Warnf("PPROF: skipping — no available bind address for port %s: %v", cfg.Server.Pprof, err)
		return
	}
	s.pprofServers = make([]*http.Server, 0, len(addrs))
	for _, addr := range addrs {
		s.pprofServers = append(s.pprofServers, &http.Server{
			Addr:              addr,
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			ReadTimeout:       0,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
			// net/http/pprof's init registers /debug/pprof/ here; without a
			// handler every pprof path would 404.
			Handler: http.DefaultServeMux,
		})
	}
}

// parseODoHDuration converts a validated key_rotation_* config value to a
// duration; "" parses to 0 (overlap default).  The value passed LoadConfig's
// validation already.
func parseODoHDuration(v string) time.Duration {
	d, _ := time.ParseDuration(v)
	return d
}

// odohRotationPeriod resolves certificate.odoh.key_rotation_period to the
// rotation period: "" is the RFC 9230 §5 RECOMMENDED daily default, the
// ODoHRotationOff ("off"/"0") sentinel disables rotation, and any other
// validated duration passes through (floor 1m).
func odohRotationPeriod(v string) time.Duration {
	switch v {
	case "":
		return config.DefaultODoHKeyRotation
	case config.ODoHRotationOff, "0":
		return 0
	}
	d, _ := time.ParseDuration(v)
	return d
}

// warnRelayOverlaps surfaces relay policies whose allow entries silently
// override deny entries under the allow-wins semantics (the ACL's
// startup warning, relay-side twin) — one line per carrying listener.
func warnRelayOverlaps(cfg *config.ServerConfig) {
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		for _, r := range l.Riders {
			if overlaps := config.RelayOverlapEntries(r.Relay); len(overlaps) > 0 {
				log.Warnf("CONFIG: relay (%s %s, %s rider) allow entries override deny (allow wins): %s",
					l.Proto, cfg.ListenerPort(l.Proto), r.Name, strings.Join(overlaps, ", "))
			}
		}
		if overlaps := config.RelayOverlapEntries(l.Relay); len(overlaps) > 0 {
			log.Warnf("CONFIG: relay (%s %s) allow entries override deny (allow wins): %s",
				l.Proto, cfg.ListenerPort(l.Proto), strings.Join(overlaps, ", "))
		}
	}
}

// relayPortList renders the resolved relay target-port allowlist for the
// startup log: the explicit entries, or the shared 443 default.
func relayPortList(p *config.RelayPolicy) []config.RelayPort {
	if p == nil || p.Ports == nil || len(p.Ports.Allow) == 0 {
		out := make([]config.RelayPort, 0, len(config.DefaultRelayAllowPorts))
		for _, port := range config.DefaultRelayAllowPorts {
			out = append(out, config.RelayPort{Lo: uint16(port), Hi: uint16(port)}) //nolint:gosec // G115: the shared fail-closed default (443)
		}
		return out
	}
	return p.Ports.Allow
}

// listenerEndpoint returns the HTTP query path of an HTTP-family listener
// (the descriptor default when the entry omits path).
func listenerEndpoint(l *config.ListenerConfig) string {
	if l == nil || l.Path == "" {
		return config.DefaultQueryPath
	}
	return l.Path
}

// odohTLSFamily resolves the oDoH TLS family: the standalone entry's own
// site, or the odoh rider on the DoH listener (ViaDOH).  Validation makes
// the two mutually exclusive — one TLS-family serving site.
func odohTLSFamily(cfg *config.ServerConfig) odoh.Family {
	if l := cfg.Listener(config.ProtoODOH); l != nil {
		return odohFamilyConfig(cfg.ListenerPort(config.ProtoODOH), &l.ODoHPolicy, l.Relay, false)
	}
	if l := cfg.Listener(config.ProtoHTTPS); l != nil {
		if m := l.Rider(config.RiderODOH); m != nil {
			return odohFamilyConfig(cfg.ListenerPort(config.ProtoHTTPS), &m.ODoHPolicy, m.Relay, true)
		}
	}
	return odoh.Family{}
}

// odohRiderFamily resolves a rider-only family (QUIC / TLCP): the odoh
// rider mount on the family's listener.
func odohRiderFamily(cfg *config.ServerConfig, l *config.ListenerConfig) odoh.Family {
	if l == nil {
		return odoh.Family{}
	}
	m := l.Rider(config.RiderODOH)
	if m == nil {
		return odoh.Family{}
	}
	return odohFamilyConfig(cfg.ListenerPort(l.Proto), &m.ODoHPolicy, m.Relay, true)
}

// odohFamilyConfig converts one oDoH transport family's listener block to
// the odoh service's family config; viaDOH records whether the family's
// HTTP handlers route it (inherent for riders).  relay is the mount's (or
// the standalone entry's) shared relay policy; nil = relay defaults.
func odohFamilyConfig(port string, pol *config.ODoHPolicy, relay *config.RelayPolicy, viaDOH bool) odoh.Family {
	f := odoh.Family{
		Port:   port,
		Mode:   pol.Mode,
		Relay:  relay,
		ViaDOH: viaDOH,
	}
	if pol.Paths != nil {
		f.Paths = pol.Paths
	}
	return f
}

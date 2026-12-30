package server

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/handler"
	"zjdns/server/protocol"
	serverdnscrypt "zjdns/server/protocol/dnscrypt"
	jsonapisvc "zjdns/server/protocol/jsonapi"
	"zjdns/server/protocol/odoh"
	serverplain "zjdns/server/protocol/plain"
	"zjdns/server/protocol/shared"
	servertlcp "zjdns/server/protocol/tlcp"
	"zjdns/server/protocol/tls"
)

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

	// The ODoH service is built once and injected into every transport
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
			KeySeed:       cfg.Server.Certificate.ODoH.KeySeed,
			RotatePeriod:  odohRotationPeriod(cfg.Server.Certificate.ODoH.KeyRotationPeriod),
			RotateOverlap: parseODoHDuration(cfg.Server.Certificate.ODoH.KeyRotationOverlap),
		})
		if err != nil {
			return fmt.Errorf("ODoH service init: %w", err)
		}
		// The relay role's opaque exchanges never reach the middleware
		// chain — the service records them on the journal itself.
		s.odoh.SetRelayRecorder(s.cacheStore)
	}

	// The JSON API (the `json` rider) is built once from the listeners
	// table — each HTTP-family mount carries its path and the ridden
	// listener's DoH path — and registered beside the ODoH service.  Rider
	// mounts resolve through the wiring's local rider registry — one
	// entry per rider service; each HTTP-family listener entry's riders[]
	// drives the family mounts (descriptor AcceptsRiders pre-validated the
	// names, MountRiders rejects duplicates and unknowns).
	s.jsonapi = jsonapisvc.New(h, trustedProxies, jsonAPIConfig(cfg))
	riders := map[string]protocol.Rider{}
	if s.odoh != nil {
		riders[config.RiderODoH] = s.odoh.AsRider()
	}
	riders[config.RiderJSON] = s.jsonapi.AsRider()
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

			SelfSigned:   cfg.Server.Certificate.TLS.SelfSigned,
			CertFile:     cfg.Server.Certificate.TLS.CertFile,
			KeyFile:      cfg.Server.Certificate.TLS.KeyFile,
			ClientCAFile: cfg.Server.Certificate.TLS.ClientCAFile,
			Domain:       cfg.Server.Certificate.Domain,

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
		// The ODoH family logs live with the wiring — the only place that
		// sees all three transports at once.
		if st := s.odoh.TLSStatus(); st.Enabled && st.ViaDOH {
			log.Infof("TLS: ODoH served on the DoH listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		if st := s.odoh.QUICStatus(); st.Enabled {
			log.Infof("TLS: ODoH3 served on the DoH3 listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		if st := s.jsonapi.TLSStatus(); st.Enabled {
			log.Infof("TLS: JSON API served on the DoH listener (port %s, path %s)", st.Port, st.Path)
		}
		if st := s.jsonapi.QUICStatus(); st.Enabled {
			log.Infof("TLS: JSON API served on the DoH3 listener (port %s, path %s)", st.Port, st.Path)
		}
		tlsSrv, err := tls.New(h, &tlsCfg)
		if err != nil {
			return fmt.Errorf("TLS server init: %w", err)
		}
		s.tls = tlsSrv
		// Standalone TLS-family site: a dedicated eTLS listener fed the
		// service's handler — built after the tls server, whose config it
		// clones.  The JSON API's standalone listener is the same
		// mechanics (tls.StandaloneHTTPS) with its own handler.
		if st := s.odoh.TLSStatus(); st.Enabled && !st.ViaDOH {
			s.odohStandalone = odoh.NewStandalone(st.Port, s.odoh.StandaloneHandler(), tlsSrv.ETLSConfigForDOH())
		}
		if st := s.jsonapi.StandaloneStatus(); st.Enabled {
			s.jsonStandalone = tls.NewStandaloneHTTPS(config.ProtoJSON, "JSON API", st.Port, s.jsonapi.StandaloneHandler(), tlsSrv.ETLSConfigForDOH())
			log.Infof("TLS: JSON API served on a standalone listener (port %s, path %s)", st.Port, st.Path)
		}
	}

	// Create the TLCP server before the shared Manager so that TLCP-side
	// handlers can be wired into the shared config.
	if cfg.Server.Certificate.TLCP.IsEnabled() && (cfg.ListenerPort(config.ProtoTLCP) != "" || cfg.ListenerPort(config.ProtoHTTPTLCP) != "" || cfg.ListenerPort(config.ProtoDTLCP) != "") {
		if st := s.odoh.TLCPStatus(); st.Enabled {
			log.Infof("TLCP: ODoH served on the DoH-TLCP listener (port %s, mode %s, target %s)", st.Port, st.Mode, st.TargetPath)
		}
		if st := s.jsonapi.TLCPStatus(); st.Enabled {
			log.Infof("TLCP: JSON API served on the DoH-TLCP listener (port %s, path %s)", st.Port, st.Path)
		}
		tlcpRiders, rerr := mountRiders(httpTLCP, config.ProtoHTTPTLCP)
		if rerr != nil {
			return rerr
		}
		tlcpSrv, err := servertlcp.New(&servertlcp.Options{
			Certificate:  &cfg.Server.Certificate.TLCP,
			Domain:       cfg.Server.Certificate.Domain,
			ClientCAFile: cfg.Server.Certificate.TLCP.ClientCAFile,
			DOTPort:      cfg.ListenerPort(config.ProtoTLCP),
			DOHPort:      cfg.ListenerPort(config.ProtoHTTPTLCP),
			DOHEndpoint:  listenerEndpoint(httpTLCP),
			DTLCPPort:    cfg.ListenerPort(config.ProtoDTLCP),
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
		// The anonymized relay's opaque exchanges never reach the
		// middleware chain — the server records them on the journal itself.
		dnscryptSrv.SetRelayRecorder(s.cacheStore)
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
					Port:           g.port,
					TLSCfg:         s.tls.ETLSConfigForDOH(),
					NextProtos:     config.NextProtoDOH,
					TLCPNextProtos: config.NextProtoHTTPTLCP,
					DOHHandler:     s.tls.DOHHandler(),
					WrapConn:       wrapConn,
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
				group.ClassifyDNSCrypt = s.classifySharedDNSCrypt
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

// classifySharedDNSCrypt is the shared-port DNSCrypt classification the
// wiring hands to the UDP demux.  Relay queries route with the encrypted
// ones: the anonymized magic opens 0xff×8, so demux's QUIC long-header rule
// (first byte ≥ 0xC0, ≥1200B) would swallow every large relay datagram —
// the PQ inner query rides exactly there — as an invalid QUIC Initial.
func (s *Server) classifySharedDNSCrypt(data []byte) string {
	if s.dnscryptServer.HasClientMagic(data) || s.dnscryptServer.RelayHandles(data) {
		return "dnscrypt"
	}
	return ""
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

// jsonAPIConfig resolves the JSON API's sites from the listeners table: one
// Family per HTTP-family listener carrying the `json` rider — its port, the
// rider's path, and the ridden listener's DoH path (the Cloudflare-style
// Accept dispatch site) — plus the standalone `json` entry, whose path is
// the API path.  The TLCP family reads the SNI client-name credential off
// its stashed conn (r.TLS stays nil on TLCP connections).
func jsonAPIConfig(cfg *config.ServerConfig) *jsonapisvc.Config {
	out := &jsonapisvc.Config{Domain: cfg.Server.Certificate.Domain}
	for _, fam := range []struct {
		proto string
		dst   *jsonapisvc.Family
	}{
		{config.ProtoHTTPS, &out.TLS},
		{config.ProtoHTTP3, &out.QUIC},
		{config.ProtoHTTPTLCP, &out.TLCP},
	} {
		l := cfg.Listener(fam.proto)
		if l == nil {
			continue
		}
		if m := l.Rider(config.RiderJSON); m != nil {
			fam.dst.Port = cfg.ListenerPort(fam.proto)
			fam.dst.Path = m.JSONPath()
			fam.dst.DOHPath = listenerEndpoint(l)
		}
	}
	if l := cfg.Listener(config.ProtoJSON); l != nil {
		out.Standalone = jsonapisvc.Family{Port: cfg.ListenerPort(config.ProtoJSON), Path: l.Path}
	}
	out.TLCP.ServerName = servertlcp.ServerName
	out.TLCP.CertIdentity = servertlcp.CertIdentity
	return out
}

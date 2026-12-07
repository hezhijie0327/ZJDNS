package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"zjdns/internal/log"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// MQTypeMetaTypes are the RRTYPEs that must not appear in an MQTYPE-Query
// list or as its primary question: RFC 6895 §3.1 Meta-TYPEs and QTYPEs.
// Shared by config validation and the server-side MQTYPE middleware.
var MQTypeMetaTypes = map[uint16]struct{}{
	dns.TypeANY: {}, dns.TypeAXFR: {}, dns.TypeIXFR: {},
	dns.TypeMAILA: {}, dns.TypeMAILB: {},
	dns.TypeOPT: {}, dns.TypeTSIG: {}, dns.TypeTKEY: {},
	dns.TypeNXNAME: {}, dns.TypeReserved: {},
}

// validatePort checks that a port string is a valid numeric port in [1, 65535].
func validatePort(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	p, err := strconv.Atoi(value)
	if err != nil {
		return fmt.Errorf("%s must be a numeric port: %w", field, err)
	}
	if p < 1 || p > MaxPortNumber {
		return fmt.Errorf("%s must be between 1 and %d", field, MaxPortNumber)
	}
	return nil
}

func validateConfig(cfg *ServerConfig) error {
	if err := validateLogLevel(cfg); err != nil {
		return err
	}

	if !cfg.Server.Features.ECS.IsEmpty() {
		if err := cfg.Server.Features.ECS.Validate(); err != nil {
			return err
		}
	}

	switch cfg.Server.Features.AddressFamily {
	case "", "dual", "ipv4", "ipv6":
	default:
		return fmt.Errorf("features.address_family must be one of \"dual\", \"ipv4\", \"ipv6\", got %q", cfg.Server.Features.AddressFamily)
	}

	if _, err := cfg.Server.ParsedTrustedProxies(); err != nil {
		return err
	}

	if _, _, err := cfg.Server.ACL.Parsed(); err != nil {
		return err
	}

	rulesetTags, err := validateRuleSets(cfg)
	if err != nil {
		return err
	}

	if err := validateUpstreamServers(cfg, rulesetTags); err != nil {
		return err
	}

	if err := validateDDR(cfg); err != nil {
		return err
	}
	if err := validateCache(cfg); err != nil {
		return err
	}

	if err := validatePorts(cfg); err != nil {
		return err
	}

	if err := validateLatencyProbeDefaults(cfg.Server.Features.LatencyProbe); err != nil {
		return err
	}

	if err := validateTLSCertificateConfig(cfg); err != nil {
		return err
	}

	if err := validateTLCPCertificateConfig(cfg); err != nil {
		return err
	}

	if err := validateODoHSettings(cfg); err != nil {
		return err
	}

	if err := validateCertDomain(cfg); err != nil {
		return err
	}
	if err := validateDNSCryptRotation(cfg); err != nil {
		return err
	}
	return nil
}

// validateDNSCryptRotation checks the DNSCrypt key-rotation period: the
// same Go-duration floor as the oDoH rotation knobs, plus a ceiling at the
// certificate validity — a renewal longer than the certificates it mints
// would keep expired windows in service.
func validateDNSCryptRotation(cfg *ServerConfig) error {
	v := cfg.Server.Certificate.DNSCrypt.KeyRotationPeriod
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < DefaultODoHKeyRotationMin {
		return fmt.Errorf("server.certificate.dnscrypt.key_rotation_period must be a duration of at least %s, got %q", DefaultODoHKeyRotationMin, v)
	}
	if d > DefaultDNSCryptCertificateTTL {
		return fmt.Errorf("server.certificate.dnscrypt.key_rotation_period must not exceed the certificate validity %s, got %q", DefaultDNSCryptCertificateTTL, v)
	}
	return nil
}

// validateODoHSettings checks the Oblivious DoH listener settings: serving
// mode, and the optional hex key seed (stable HPKE key across restarts).
func validateODoHSettings(cfg *ServerConfig) error {
	odoh := &cfg.Server.Protocol.ODOH
	switch odoh.Mode {
	case "", ODoHModeTarget, ODoHModeRelay, ODoHModeDual:
	default:
		return fmt.Errorf("server.protocol.odoh.mode must be one of \"target\", \"relay\", \"dual\", got %q", odoh.Mode)
	}
	if odoh.KeySeed != "" {
		seed, err := hex.DecodeString(odoh.KeySeed)
		if err != nil {
			return fmt.Errorf("server.protocol.odoh.key_seed must be hex: %w", err)
		}
		if len(seed) < 16 {
			return fmt.Errorf("server.protocol.odoh.key_seed must be at least 16 bytes of hex, got %d", len(seed))
		}
	}
	// "off" explicitly disables the default daily rotation (RFC 9230 §5);
	// a zero duration ("0") means the same, any other value is a duration
	// above the floor.
	if odoh.KeyRotationPeriod != "" && odoh.KeyRotationPeriod != ODoHRotationOff {
		d, err := time.ParseDuration(odoh.KeyRotationPeriod)
		if err != nil || (d > 0 && d < DefaultODoHKeyRotationMin) {
			return fmt.Errorf("server.protocol.odoh.key_rotation_period must be a duration of at least %s, got %q", DefaultODoHKeyRotationMin, odoh.KeyRotationPeriod)
		}
	}
	if odoh.KeyRotationOverlap != "" {
		d, err := time.ParseDuration(odoh.KeyRotationOverlap)
		if err != nil || d < DefaultODoHKeyRotationMin {
			return fmt.Errorf("server.protocol.odoh.key_rotation_overlap must be a duration of at least %s, got %q", DefaultODoHKeyRotationMin, odoh.KeyRotationOverlap)
		}
	}
	return validateODoHPaths(cfg, odoh)
}

// validateODoHPaths rejects path collisions that would shadow an endpoint:
// routeODOH matches the relay and key-config endpoints by path before the
// media-type dispatch, so a collision makes the shadowed endpoint
// unreachable.  The three oDoH paths always share one listener (the target
// path is the sole media-type-dispatched exception and may equal a DoH
// path); DoH endpoints collide only when the ports coincide.
func validateODoHPaths(cfg *ServerConfig, odoh *ODoHSettings) error {
	normalize := func(p, def string) string {
		if p == "" {
			p = def
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p
	}
	target := normalize(odoh.TargetPath, DefaultODoHTargetPath)
	relay := normalize(odoh.RelayPath, DefaultODoHRelayPath)
	configs := normalize(odoh.ConfigsPath, DefaultODoHConfigsPath)
	paths := []struct{ path, field string }{
		{target, "server.protocol.odoh.target_path"},
		{relay, "server.protocol.odoh.relay_path"},
		{configs, "server.protocol.odoh.configs_path"},
	}
	for i := range paths {
		for j := i + 1; j < len(paths); j++ {
			if paths[i].path == paths[j].path {
				return fmt.Errorf("%s and %s must differ, both are %q", paths[i].field, paths[j].field, paths[i].path)
			}
		}
	}
	proto := &cfg.Server.Protocol
	for _, r := range []struct {
		port, endpoint, field string
	}{
		{proto.HTTPS.Port, proto.HTTPS.Endpoint, "server.protocol.https.endpoint"},
		{proto.HTTP3.Port, proto.HTTP3.Endpoint, "server.protocol.http3.endpoint"},
		{proto.HTTPTLCP.Port, proto.HTTPTLCP.Endpoint, "server.protocol.http_tlcp.endpoint"},
	} {
		if odoh.Port != r.port {
			continue
		}
		doh := normalize(r.endpoint, DefaultQueryPath)
		for _, p := range paths[1:] { // target is media-type dispatched, it may share a DoH path
			if p.path == doh {
				return fmt.Errorf("%s %q must differ from %s %q on the shared port", p.field, p.path, r.field, doh)
			}
		}
	}
	return nil
}

func validateLogLevel(cfg *ServerConfig) error {
	levelStr := strings.TrimSpace(cfg.Server.LogLevel)
	if levelStr == "" {
		levelStr = log.DefaultLevel
	}

	// ParseLevelFilter supports both plain levels ("debug") and
	// component-filtered levels ("debug:upstream,recursion").
	lvl, components := log.ParseLevelFilter(levelStr, log.Info)
	log.Default.SetLevel(lvl)
	if len(components) > 0 {
		log.Default.SetComponentFilter(components)
		log.Infof("CONFIG: log level set to %s, components filtered to: %v", lvl.String(), components)
	} else {
		log.Infof("CONFIG: log level set to %s", lvl.String())
	}

	// Return an error for truly invalid level strings so validation
	// fails startup instead of silently defaulting.
	baseLevel, _, _ := strings.Cut(strings.ToLower(levelStr), ":")
	switch baseLevel {
	case "error", "warn", "info", "debug":
		return nil
	default:
		return fmt.Errorf("invalid log level: %q", cfg.Server.LogLevel)
	}
}

func validateRuleSets(cfg *ServerConfig) (map[string]bool, error) {
	rulesetTags := make(map[string]bool)
	for i, rs := range cfg.RuleSet {
		if rs.Tag == "" {
			return nil, fmt.Errorf("ruleset %d: tag cannot be empty", i)
		}
		if rulesetTags[rs.Tag] {
			return nil, fmt.Errorf("ruleset %d: duplicate tag '%s'", i, rs.Tag)
		}
		rulesetTags[rs.Tag] = true
		if rs.Type != "ip" && rs.Type != "domain" {
			return nil, fmt.Errorf("ruleset %d: type must be 'ip' or 'domain', got '%s'", i, rs.Type)
		}
		if rs.File == "" && len(rs.Rule) == 0 {
			return nil, fmt.Errorf("ruleset %d: must specify 'rule' or 'file'", i)
		}
		if rs.File != "" && !zdnsutil.IsValidFilePath(rs.File) {
			return nil, fmt.Errorf("ruleset %d: file not found: %s", i, rs.File)
		}
	}
	return rulesetTags, nil
}

// validateDDR checks that DDR (Discovery of Designated Resolvers) IPv4/IPv6
// addresses are valid IPs when non-empty. Invalid values would silently create
// malformed zone entries during DDR record generation.
func validateDDR(cfg *ServerConfig) error {
	if v4 := cfg.Server.Features.DDR.IPv4; v4 != "" {
		if ip := net.ParseIP(v4); ip == nil || ip.To4() == nil {
			return fmt.Errorf("server.features.ddr.ipv4: %q is not a valid IPv4 address", v4)
		}
	}
	if v6 := cfg.Server.Features.DDR.IPv6; v6 != "" {
		// To16() is non-nil for IPv4 strings too (IPv4-mapped form) — an
		// IPv4 literal would pass and produce a malformed AAAA DDR record.
		// A true IPv6 address is one whose To4() is nil.
		if ip := net.ParseIP(v6); ip == nil || ip.To4() != nil {
			return fmt.Errorf("server.features.ddr.ipv6: %q is not a valid IPv6 address", v6)
		}
	}
	return nil
}

func validateCache(cfg *ServerConfig) error {
	for _, store := range []struct {
		name  string
		limit LimitSettings
	}{
		{"entries", cfg.Server.Features.Cache.Entries.Limit},
		{"latency", cfg.Server.Features.Cache.Latency.Limit},
		{"delegation", cfg.Server.Features.Cache.Delegation.Limit},
	} {
		if store.limit.Mem < 0 {
			return fmt.Errorf("server.features.cache.%s.limit.mem must be zero or positive", store.name)
		}
		if store.limit.Disk < 0 {
			return fmt.Errorf("server.features.cache.%s.limit.disk must be zero or positive", store.name)
		}
	}
	return nil
}

func validatePorts(cfg *ServerConfig) error {
	proto := &cfg.Server.Protocol

	// Validate all non-empty ports.
	for _, p := range []struct{ field, value string }{
		{"server.protocol.udp", proto.UDP},
		{"server.protocol.tcp", proto.TCP},
		{"server.protocol.tls", proto.TLS},
		{"server.protocol.quic", proto.QUIC},
		{"server.protocol.https.port", proto.HTTPS.Port},
		{"server.protocol.http3.port", proto.HTTP3.Port},
		{"server.protocol.tlcp", proto.TLCP},
		{"server.protocol.http_tlcp.port", proto.HTTPTLCP.Port},
		{"server.protocol.dtls", proto.DTLS},
		{"server.protocol.dtlcp", proto.DTLCP},
		{"server.protocol.dnscrypt", proto.DNSCrypt},
		{"server.protocol.odoh.port", proto.ODOH.Port},
	} {
		if p.value != "" {
			if err := validatePort(p.field, p.value); err != nil {
				return err
			}
		}
	}
	if cfg.Server.Pprof != "" {
		if err := validatePort("server.pprof", cfg.Server.Pprof); err != nil {
			return err
		}
	}

	// Detect port conflicts.  TCP and UDP ports are tracked separately —
	// e.g. UDP:53 and TCP:53 can coexist, but TLS:853 and TCP:853 cannot.
	type portEntry struct {
		field     string
		value     string
		transport string // "tcp" or "udp"
	}
	entries := []portEntry{
		{"server.protocol.udp", proto.UDP, "udp"},
		{"server.protocol.tcp", proto.TCP, "tcp"},
		{"server.protocol.tls", proto.TLS, "tcp"},
		{"server.protocol.quic", proto.QUIC, "udp"},
		{"server.protocol.https.port", proto.HTTPS.Port, "tcp"},
		{"server.protocol.http3.port", proto.HTTP3.Port, "udp"},
		{"server.protocol.tlcp", proto.TLCP, "tcp"},
		{"server.protocol.http_tlcp.port", proto.HTTPTLCP.Port, "tcp"},
		{"server.protocol.dtls", proto.DTLS, "udp"},
		{"server.protocol.dtlcp", proto.DTLCP, "udp"},
		{"server.protocol.dnscrypt", proto.DNSCrypt, "udp"},
		{"server.protocol.dnscrypt", proto.DNSCrypt, "tcp"}, // the DNSCrypt listener binds both
		{"server.protocol.odoh.port", proto.ODOH.Port, "tcp"},
		{"server.pprof", cfg.Server.Pprof, "tcp"},
	}

	tcpSeen := map[string]string{}
	udpSeen := map[string]string{}
	// Certain protocol groups may share the same port via record-layer
	// or first-datagram demux.  Each allowed group lists the fields that
	// may coexist on the same port.
	type sharedGroup struct {
		port      string
		fields    []string
		transport string
	}
	var sharedGroups []sharedGroup
	// TCP 443: HTTPS + HTTPoverTLCP + DNSCrypt (record-layer / length-prefix demux).
	// Any subset of these may share the same TCP port.
	if tcp443Fields := func() []string {
		port := proto.HTTPS.Port
		if port == "" {
			return nil
		}
		var f []string
		if proto.HTTPS.Port == port {
			f = append(f, "server.protocol.https.port")
		}
		if proto.HTTPTLCP.Port == port {
			f = append(f, "server.protocol.http_tlcp.port")
		}
		if proto.DNSCrypt != "" && proto.DNSCrypt == port {
			f = append(f, "server.protocol.dnscrypt")
		}
		if proto.ODOH.Port != "" && proto.ODOH.Port == port {
			// oDoH rides the DoH listeners when it shares their port — the
			// DoH handler routes oDoH requests over both record layers.
			f = append(f, "server.protocol.odoh.port")
		}
		if len(f) < 2 {
			return nil
		}
		return f
	}(); tcp443Fields != nil {
		sharedGroups = append(sharedGroups, sharedGroup{
			port:      proto.HTTPS.Port,
			fields:    tcp443Fields,
			transport: "tcp",
		})
	}
	// HTTPoverTLCP + oDoH without HTTPS on that port: the standalone DoH-TLCP
	// listener serves both over the TLCP record layer.
	if proto.HTTPTLCP.Port != "" && proto.ODOH.Port == proto.HTTPTLCP.Port && proto.ODOH.Port != proto.HTTPS.Port {
		sharedGroups = append(sharedGroups, sharedGroup{
			port:      proto.HTTPTLCP.Port,
			fields:    []string{"server.protocol.http_tlcp.port", "server.protocol.odoh.port"},
			transport: "tcp",
		})
	}
	// TCP 853: TLS(DoT) + TLCP(DoT) (record-layer demux).
	if proto.TLS != "" && proto.TLS == proto.TLCP {
		sharedGroups = append(sharedGroups, sharedGroup{
			port:      proto.TLS,
			fields:    []string{"server.protocol.tls", "server.protocol.tlcp"},
			transport: "tcp",
		})
	}
	// UDP shared: QUIC(DoQ) + DTLS + DTLCP + DNSCrypt + HTTP3 (first-datagram demux).
	// Any subset (≥2) of these may share the same UDP port (any port).
	// Multiple independent shared groups are allowed (e.g. 853 and 443).
	// Note: QUIC(DoQ) and HTTP3 are both QUIC-based and indistinguishable at
	// the byte level; they must not coexist on the same shared port.
	{
		candidates := []struct {
			port  string
			field string
		}{
			{proto.QUIC, "server.protocol.quic"},
			{proto.DTLS, "server.protocol.dtls"},
			{proto.DTLCP, "server.protocol.dtlcp"},
		}
		if proto.DNSCrypt != "" {
			candidates = append(candidates, struct {
				port  string
				field string
			}{proto.DNSCrypt, "server.protocol.dnscrypt"})
		}
		if proto.HTTP3.Port != "" {
			candidates = append(candidates, struct {
				port  string
				field string
			}{proto.HTTP3.Port, "server.protocol.http3.port"})
		}
		// QUIC (DoQ) and HTTP3 are both QUIC at the byte level — a shared
		// port cannot demux them, so the combination is rejected outright
		// instead of forming a group whose two listeners would race for the
		// same socket.
		if proto.QUIC != "" && proto.HTTP3.Port != "" && proto.QUIC == proto.HTTP3.Port {
			return fmt.Errorf("configuration validation failed: server.protocol.quic and server.protocol.http3.port are both QUIC and cannot share UDP port %s (indistinguishable at the byte level)", proto.QUIC)
		}
		// Group candidates by port; emit a sharedGroup for each port with ≥2 protocols.
		portFields := map[string][]string{}
		for _, c := range candidates {
			if c.port != "" {
				portFields[c.port] = append(portFields[c.port], c.field)
			}
		}
		for port, fields := range portFields {
			if len(fields) >= 2 {
				sharedGroups = append(sharedGroups, sharedGroup{port: port, fields: fields, transport: "udp"})
			}
		}
	}
	// sharedGroupFields returns the allowed field set for e's port if it
	// belongs to a known shared-port group (or "").
	sharedGroupFields := func(e portEntry) []string {
		for _, g := range sharedGroups {
			// Membership matters: a protocol that merely uses the same
			// port as a group is not demuxed by it and would race the
			// group for the bind.
			if e.value == g.port && e.transport == g.transport && slices.Contains(g.fields, e.field) {
				return g.fields
			}
		}
		return nil
	}
	for _, e := range entries {
		if e.value == "" {
			continue
		}
		var seen map[string]string
		if e.transport == "udp" {
			seen = udpSeen
		} else {
			seen = tcpSeen
		}
		if first, ok := seen[e.value]; ok {
			// Allow known shared-port group members to coexist.
			if allowed := sharedGroupFields(e); allowed != nil {
				allInGroup := true
				for port, field := range seen {
					if port != e.value {
						continue
					}
					found := slices.Contains(allowed, field)
					if !found {
						allInGroup = false
						break
					}
				}
				if allInGroup {
					continue
				}
			}
			return fmt.Errorf("port conflict: %s=%s and %s=%s both use %s port %s",
				e.field, e.value, first, e.value, e.transport, e.value)
		}
		seen[e.value] = e.field
	}
	return nil
}

// normalizeLatencyProbePort sets a default port when the configured port is ≤ 0.
// Must be called before validateProbePort.
func normalizeLatencyProbePort(port *int, defaultPort int) {
	if *port <= 0 {
		*port = defaultPort
	}
}

// validateProbePort validates that a latency probe port is in range [1, MaxPortNumber].
// Does not mutate *port — normalization is handled by normalizeLatencyProbePort.
func validateProbePort(index int, protocol string, port int) error {
	if port > MaxPortNumber {
		return fmt.Errorf("latency_probe step %d: %s port must be between 1 and %d", index, protocol, MaxPortNumber)
	}
	return nil
}

func validateLatencyProbeStep(index int, step *LatencyProbeStep) error {
	protocol := strings.ToLower(strings.TrimSpace(step.Protocol))
	if protocol == "" {
		return fmt.Errorf("latency_probe step %d: protocol cannot be empty", index)
	}
	// Write the normalized protocol back: the probe engine switches on the
	// stored value, so an uppercase config entry would pass validation here
	// and then die at runtime with "unsupported probe protocol".
	step.Protocol = protocol
	switch protocol {
	case ProtoPing:
	case ProtoTCP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTP)
		return validateProbePort(index, ProtoTCP, step.Port)
	case ProtoUDP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortDNS)
		return validateProbePort(index, ProtoUDP, step.Port)
	case ProtoHTTP:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTP)
		return validateProbePort(index, ProtoHTTP, step.Port)
	case ProtoHTTPS:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTPS)
		return validateProbePort(index, ProtoHTTPS, step.Port)
	case ProtoHTTP3:
		normalizeLatencyProbePort(&step.Port, DefaultProbePortHTTPS)
		return validateProbePort(index, ProtoHTTP3, step.Port)
	default:
		return fmt.Errorf("latency_probe step %d: unsupported protocol %s", index, step.Protocol)
	}
	return nil
}

func validateLatencyProbeDefaults(steps []LatencyProbeStep) error {
	for i, step := range steps {
		if err := validateLatencyProbeStep(i, &steps[i]); err != nil {
			return err
		}
		if step.Timeout <= 0 {
			steps[i].Timeout = int(DefaultLatencyProbeTimeout / time.Millisecond)
		}
	}
	return nil
}

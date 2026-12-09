package config

import (
	"encoding/hex"
	"errors"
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

// portUse records one listener (or pprof) port binding for conflict
// detection.
type portUse struct {
	proto   string
	port    string
	sockets []string
}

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

	if err := validateListeners(cfg); err != nil {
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

// validateListeners checks every server.listeners[] entry: known protocol,
// listener-valid, no duplicates, port format, certificate sufficiency,
// rider legality, and per-site oDoH path rules.  The descriptor table is
// the only protocol knowledge this consults.
func validateListeners(cfg *ServerConfig) error {
	seen := make(map[string]bool, len(cfg.Server.Listeners))
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := Protocol(l.Proto)
		if !ok {
			return fmt.Errorf("listeners[%d]: unknown proto %q", i, l.Proto)
		}
		if !d.Listener {
			return fmt.Errorf("listeners[%d]: %q is not a listener protocol (transport only)", i, l.Proto)
		}
		if seen[l.Proto] {
			return fmt.Errorf("listeners[%d]: duplicate proto %q — one entry per protocol", i, l.Proto)
		}
		seen[l.Proto] = true
		if l.Port != "" {
			if err := validatePort(fmt.Sprintf("listeners[%d] (%s) port", i, l.Proto), l.Port); err != nil {
				return err
			}
		}
		// Certificate sufficiency: an enabled listener whose certificate
		// block is unconfigured would silently not start — reject instead
		// (the dnscrypt identity self-mints, so it has no such gate).
		switch d.CertID {
		case "tls":
			if !cfg.Server.Certificate.TLS.IsEnabled() {
				return fmt.Errorf("listeners[%d] (%s): certificate.tls must be configured (cert_file+key_file or self_signed)", i, l.Proto)
			}
		case "tlcp":
			if !cfg.Server.Certificate.TLCP.IsEnabled() {
				return fmt.Errorf("listeners[%d] (%s): certificate.tlcp must be configured (self_signed or the four sign/enc files)", i, l.Proto)
			}
		}
		// Riders: legal only where the descriptor admits them, and each
		// mount's settings validated per rider.
		for r := range l.Riders {
			rider := &l.Riders[r]
			if !slices.Contains(d.AcceptsRiders, rider.Name) {
				return fmt.Errorf("listeners[%d] (%s): rider %q not supported here (accepted: %v)", i, l.Proto, rider.Name, d.AcceptsRiders)
			}
			if rider.Name == RiderAnonymized {
				// The anonymized rider adds the relay role; "target" is the
				// riderless listener itself, so it is not a mount mode here.
				switch rider.Mode {
				case "", "relay", "dual":
				default:
					return fmt.Errorf("listeners[%d] (%s) rider anonymized: mode must be \"relay\" or \"dual\", got %q", i, l.Proto, rider.Mode)
				}
				continue
			}
			riddenPath := ""
			if len(d.NextProtos) > 0 && l.Proto != ProtoODOH {
				// HTTP-family mounts share the ridden listener's path space.
				riddenPath = l.Path
			}
			if err := validateODoHSite(fmt.Sprintf("listeners[%d] (%s) rider %s", i, l.Proto, rider.Name), &rider.ODoHPolicy, riddenPath); err != nil {
				return err
			}
			if rider.Name == RiderODOH && rider.Relay != nil {
				if err := validateRelayPolicy(fmt.Sprintf("listeners[%d] (%s) rider odoh relay", i, l.Proto), rider.Relay); err != nil {
					return err
				}
			}
		}
		if l.Relay != nil {
			if err := validateRelayPolicy(fmt.Sprintf("listeners[%d] (%s) relay", i, l.Proto), l.Relay); err != nil {
				return err
			}
		}
		// Standalone odoh listener: its own path space, self-paths only.
		if l.Proto == ProtoODOH {
			if err := validateODoHSite(fmt.Sprintf("listeners[%d] (odoh)", i), &l.ODoHPolicy, ""); err != nil {
				return err
			}
		}
	}
	// The oDoH TLS family has ONE serving site: a standalone odoh entry and
	// an odoh rider on the DoH listener are mutually exclusive (the QUIC and
	// TLCP families are rider-only and unaffected).
	if l := cfg.Listener(ProtoODOH); l != nil {
		if h := cfg.Listener(ProtoHTTPS); h != nil && h.Rider("odoh") != nil {
			return errors.New("listeners: odoh cannot be both a standalone listener and a rider on https — one TLS-family site only")
		}
	}
	// The HTTP-family path defaults need DefaultQueryPath; riders are only
	// meaningful on HTTP families, but validation must not assume any.
	if err := validateODoHIdentity(&cfg.Server.Certificate.ODOH); err != nil {
		return err
	}
	// RFC 9018 §4.4: the optional shared cookie secret is exactly 16 bytes
	// of hex — fail loudly here instead of silently falling back to a
	// random per-instance secret.
	if sec := cfg.Server.Certificate.CookieSecret; sec != "" {
		raw, err := hex.DecodeString(sec)
		if err != nil {
			return fmt.Errorf("certificate.cookie_secret: %w", err)
		}
		if len(raw) != 16 {
			return fmt.Errorf("certificate.cookie_secret: must decode to 16 bytes (32 hex chars), got %d", len(raw))
		}
	}
	return nil
}

// validateRelayPolicy checks the shared relay forwarding policy: port
// entries must be port numbers, address entries must parse as CIDR
// prefixes or bare IPs.
func validateRelayPolicy(field string, p *RelayPolicy) error {
	if p.Ports != nil {
		for _, list := range []struct {
			name  string
			ports []RelayPort
		}{{"allow", p.Ports.Allow}, {"deny", p.Ports.Deny}} {
			for _, r := range list.ports {
				if r.Lo < 1 || r.Lo > r.Hi {
					return fmt.Errorf("%s.ports.%s: %s is not a valid port entry (1-65535, lo <= hi)", field, list.name, r.String())
				}
			}
		}
	}
	if p.Addresses != nil {
		for _, list := range []struct {
			name    string
			entries []string
		}{{"allow", p.Addresses.Allow}, {"deny", p.Addresses.Deny}} {
			for _, entry := range list.entries {
				if _, _, err := net.ParseCIDR(entry); err != nil && net.ParseIP(entry) == nil {
					return fmt.Errorf("%s.addresses.%s: %q is neither a CIDR prefix nor an IP", field, list.name, entry)
				}
			}
		}
	}
	return nil
}

// validateODoHIdentity checks the shared oDoH HPKE identity: the optional
// hex key seed (stable key across restarts) and the rotation windows.
func validateODoHIdentity(id *ODoHIdentity) error {
	if id.KeySeed != "" {
		seed, err := hex.DecodeString(id.KeySeed)
		if err != nil {
			return fmt.Errorf("server.certificate.odoh.key_seed must be hex: %w", err)
		}
		if len(seed) < 16 {
			return fmt.Errorf("server.certificate.odoh.key_seed must be at least 16 bytes of hex, got %d", len(seed))
		}
	}
	// "off" explicitly disables the default daily rotation (RFC 9230 §5);
	// a zero duration ("0") means the same, any other value is a duration
	// above the floor.
	if id.KeyRotationPeriod != "" && id.KeyRotationPeriod != ODoHRotationOff {
		d, err := time.ParseDuration(id.KeyRotationPeriod)
		if err != nil || (d > 0 && d < DefaultODoHKeyRotationMin) {
			return fmt.Errorf("server.certificate.odoh.key_rotation_period must be a duration of at least %s, got %q", DefaultODoHKeyRotationMin, id.KeyRotationPeriod)
		}
	}
	if id.KeyRotationOverlap != "" {
		d, err := time.ParseDuration(id.KeyRotationOverlap)
		if err != nil || d < DefaultODoHKeyRotationMin {
			return fmt.Errorf("server.certificate.odoh.key_rotation_overlap must be a duration of at least %s, got %q", DefaultODoHKeyRotationMin, id.KeyRotationOverlap)
		}
	}
	return nil
}

// validateODoHSite checks one oDoH serving site (a standalone listener
// entry or a rider mount): mode vocabulary, self-path distinctness, and —
// for mounts sharing the ridden listener's path space — relay and configs
// must not shadow the ridden path.  routeODOH matches the relay and
// key-config endpoints by path before the media-type dispatch, so a
// collision makes the shadowed endpoint unreachable; the target path is
// the media-type-dispatched exception and may equal the ridden path.
func validateODoHSite(field string, odoh *ODoHPolicy, riddenPath string) error {
	switch odoh.Mode {
	case "", ODoHModeTarget, ODoHModeRelay, ODoHModeDual:
	default:
		return fmt.Errorf("%s.mode must be one of \"target\", \"relay\", \"dual\", got %q", field, odoh.Mode)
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
	target := normalize(odoh.targetPath(), "")
	relay := normalize(odoh.relayPath(), "")
	configs := normalize(odoh.configsPath(), "")
	paths := []struct{ path, field string }{
		{target, field + ".paths.target"},
		{relay, field + ".paths.relay"},
		{configs, field + ".paths.configs"},
	}
	for i := range paths {
		for j := i + 1; j < len(paths); j++ {
			if paths[i].path == paths[j].path {
				return fmt.Errorf("%s and %s must differ, both are %q", paths[i].field, paths[j].field, paths[i].path)
			}
		}
	}
	if riddenPath == "" {
		return nil
	}
	doh := normalize(riddenPath, DefaultQueryPath)
	for _, p := range paths[1:] { // target is media-type dispatched, it may share the ridden path
		if p.path == doh {
			return fmt.Errorf("%s %q must differ from the ridden listener path %q", p.field, p.path, doh)
		}
	}
	return nil
}

func validateLogLevel(cfg *ServerConfig) error {
	levelStr := strings.TrimSpace(cfg.Server.LogLevel)
	if levelStr == "" {
		levelStr = log.DefaultLevel
	}

	// Return an error for truly invalid level strings BEFORE mutating the
	// global logger: an invalid level must fail startup with the logger
	// untouched (side-effect-before-validation).
	baseLevel, _, _ := strings.Cut(strings.ToLower(levelStr), ":")
	switch baseLevel {
	case "error", "warn", "info", "debug":
	default:
		return fmt.Errorf("invalid log level: %q", cfg.Server.LogLevel)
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
	return nil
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

// validatePorts checks port syntax for every listener entry and rejects
// port conflicts: two listeners may share a port only when their bound
// socket kinds overlap AND the descriptor table lists them as demux
// partners (config.ProtocolDescriptor.Shares).  The pprof endpoint joins
// the TCP namespace — it never shares.
func validatePorts(cfg *ServerConfig) error {
	uses := make([]portUse, 0, len(cfg.Server.Listeners))
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := Protocol(l.Proto)
		if !ok {
			continue // reported by validateListeners
		}
		port := l.Port
		if port == "" {
			port = d.DefaultPort
		}
		if err := validatePort(fmt.Sprintf("listeners[%d] (%s) port", i, l.Proto), port); err != nil {
			return err
		}
		uses = append(uses, portUse{proto: l.Proto, port: port, sockets: d.Sockets})
	}
	if cfg.Server.Pprof != "" {
		if err := validatePort("server.pprof", cfg.Server.Pprof); err != nil {
			return err
		}
		uses = append(uses, portUse{proto: "pprof", port: cfg.Server.Pprof, sockets: []string{SocketTCP}})
	}
	for i := range uses {
		for j := i + 1; j < len(uses); j++ {
			a, b := uses[i], uses[j]
			if a.port != b.port {
				continue
			}
			common := false
			for _, s := range a.sockets {
				if slices.Contains(b.sockets, s) {
					common = true
					break
				}
			}
			if !common {
				continue
			}
			socket := socketOf(a.sockets, b.sockets)
			if pairShares(uses, a, b, socket) {
				continue
			}
			return fmt.Errorf("listeners: %s and %s both use %s port %s and cannot share it", a.proto, b.proto, socket, a.port)
		}
	}
	return nil
}

// pairShares decides whether a and b may coexist on one port and socket:
// directly (both list each other), or anchored — a third configured
// listener on the same port that both list bridges the pair (the TCP 443
// group is anchored on DoH: http-tlcp and dnscrypt coexist only through a
// configured https listener).  Incompatible is absolute — no anchor
// bridges it (QUIC and HTTP/3 initial datagrams are byte-identical; no
// demux can tell them apart, even with DNSCrypt on the same port).
func pairShares(uses []portUse, a, b portUse, socket string) bool {
	da, ok := Protocol(a.proto)
	if !ok {
		return false
	}
	db, _ := Protocol(b.proto)
	if da.SharesWith(b.proto, socket) {
		return true
	}
	if slices.Contains(da.Incompatible, b.proto) ||
		(db != nil && slices.Contains(db.Incompatible, a.proto)) {
		return false
	}
	for _, c := range uses {
		if c.port != a.port || !slices.Contains(c.sockets, socket) {
			continue
		}
		if slices.Contains(da.Shares[socket], c.proto) &&
			db != nil && slices.Contains(db.Shares[socket], c.proto) {
			return true
		}
	}
	return false
}

// socketOf returns the first socket kind two listeners both bind (the
// caller has already established the sets intersect).
func socketOf(a, b []string) string {
	for _, s := range a {
		if slices.Contains(b, s) {
			return s
		}
	}
	return SocketTCP
}

// listenerCertEnabled reports whether any enabled listener consumes the
// named certificate block (descriptor CertID: "tls" | "tlcp" | "dnscrypt").
func listenerCertEnabled(cfg *ServerConfig, certID string) bool {
	for i := range cfg.Server.Listeners {
		if d, ok := Protocol(cfg.Server.Listeners[i].Proto); ok && d.CertID == certID {
			return true
		}
	}
	return false
}

// normalizeLatencyProbePort sets a default port when the configured port is ≤ 0.
// Must be called before validateProbePort.
func normalizeLatencyProbePort(port *int, defaultPort int) {
	if *port <= 0 {
		*port = defaultPort
	}
}

// validateProbePort validates that a latency probe port is ≤ MaxPortNumber;
// the lower bound is guaranteed by normalizeLatencyProbePort (≤0 → default),
// which must run first.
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

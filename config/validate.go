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
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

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

// validatePort checks that a port string is a valid numeric port in
// [1, 65535] and returns its canonical decimal form — "0443" and "+443"
// parse to the same socket as "443", so every consumer (the conflict gate,
// the port-topology group key, the encrypted-UDP check) must see one
// spelling.  The caller writes the canonical form back into the config.
func validatePort(field, value string) (string, error) {
	if value == "" {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	p, err := strconv.Atoi(value)
	if err != nil {
		return "", fmt.Errorf("%s must be a numeric port: %w", field, err)
	}
	if p < 1 || p > MaxPortNumber {
		return "", fmt.Errorf("%s must be between 1 and %d", field, MaxPortNumber)
	}
	return strconv.Itoa(p), nil
}

func validateConfig(cfg *ServerConfig) error {
	if err := validateLogLevel(cfg); err != nil {
		return err
	}

	if ecs := cfg.Server.Features.ECS; !ecs.IsEmpty() || ecs.IPv4Prefix != 0 || ecs.IPv6Prefix != 0 {
		if err := ecs.Validate(); err != nil {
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
// same Go-duration floor as the ODoH rotation knobs, plus a ceiling at the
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
// rider legality, and per-site ODoH path rules.  The descriptor table is
// the only protocol knowledge this consults.
func validateListeners(cfg *ServerConfig) error {
	seen := make(map[string]bool, len(cfg.Server.Listeners))
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := Protocol(l.Proto)
		if !ok {
			return fmt.Errorf("listeners[%d]: unknown proto %q", i, l.Proto)
		}
		if !d.IsListener {
			return fmt.Errorf("listeners[%d]: %q is not a listener protocol (transport only)", i, l.Proto)
		}
		if seen[l.Proto] {
			return fmt.Errorf("listeners[%d]: duplicate proto %q — one entry per protocol", i, l.Proto)
		}
		seen[l.Proto] = true
		if l.Port != "" {
			port, err := validatePort(fmt.Sprintf("listeners[%d] (%s) port", i, l.Proto), l.Port)
			if err != nil {
				return err
			}
			l.Port = port
			// RFC 9250 §4.1.1 / RFC 8094 §3: an encrypted UDP listener never
			// shares the plain-DNS port — the RFCs forbid it to avoid confusion
			// with cleartext DNS over UDP.  HTTP/3 initials are byte-identical
			// QUIC and DTLCP is the DTLS record shape: the same refusal covers
			// all four encrypted-UDP listeners.
			if l.Proto == ProtoQUIC || l.Proto == ProtoDTLS || l.Proto == ProtoHTTP3 || l.Proto == ProtoDTLCP {
				if p, err := strconv.Atoi(l.Port); err == nil && strconv.Itoa(p) == DefaultUDPPort {
					return fmt.Errorf("listeners[%d] (%s): port %s is reserved for plain DNS (RFC 9250 §4.1.1, RFC 8094 §3)", i, l.Proto, DefaultUDPPort)
				}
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
			field := fmt.Sprintf("listeners[%d] (%s) rider %s", i, l.Proto, rider.Name)
			if err := validateRiderSettings(field, rider); err != nil {
				return err
			}
			if rider.Name == RiderAnonymized {
				// The anonymized rider adds the relay role; "target" is the
				// riderless listener itself, so it is not a mount mode here.
				switch rider.Mode {
				case "", ODoHModeRelay, ODoHModeDual:
				default:
					return fmt.Errorf("%s: mode must be \"relay\" or \"dual\", got %q", field, rider.Mode)
				}
				if rider.Relay != nil {
					if err := validateRelayPolicy(fmt.Sprintf("listeners[%d] (%s) rider anonymized relay", i, l.Proto), rider.Relay); err != nil {
						return err
					}
				}
				continue
			}
			riddenPath := ""
			if len(d.NextProtos) > 0 && l.Proto != ProtoODoH {
				// HTTP-family mounts share the ridden listener's path space.
				riddenPath = l.Path
			}
			if rider.Name == RiderJSON {
				continue
			}
			if err := validateODoHSite(field, &rider.ODoHPolicy, riddenPath); err != nil {
				return err
			}
			if rider.Name == RiderODoH && rider.Relay != nil {
				if err := validateRelayPolicy(fmt.Sprintf("listeners[%d] (%s) rider odoh relay", i, l.Proto), rider.Relay); err != nil {
					return err
				}
			}
		}
		// The json and odoh riders both match by path ahead of the DoH
		// handler: their paths must stay disjoint on one listener.
		if j, o := l.Rider(RiderJSON), l.Rider(RiderODoH); j != nil && o != nil {
			if err := validateJSONRiderPaths(fmt.Sprintf("listeners[%d] (%s)", i, l.Proto), j, o); err != nil {
				return err
			}
		}
		// The relay policy is the ODoH families' forwarding policy — its
		// sole consumer is the standalone odoh site (protocols_odoh.go).
		// On any other listener the block is a silently ignored
		// misconfiguration: reject it instead of validating it into a
		// no-op (the same fail-loud rule the standalone json entry
		// enforces for ODoH rider settings).
		if l.Relay != nil && l.Proto != ProtoODoH {
			return fmt.Errorf("listeners[%d] (%s): relay is an ODoH-only forwarding policy — this listener has no relay role", i, l.Proto)
		}
		if l.Relay != nil {
			if err := validateRelayPolicy(fmt.Sprintf("listeners[%d] (%s) relay", i, l.Proto), l.Relay); err != nil {
				return err
			}
		}
		// Standalone odoh listener: its own path space, self-paths only.
		if l.Proto == ProtoODoH {
			if err := validateODoHSite(fmt.Sprintf("listeners[%d] (odoh)", i), &l.ODoHPolicy, ""); err != nil {
				return err
			}
		}
		// Standalone json listener: it carries no mode and no relay role.
		// A silently ignored block is a misconfiguration the operator never
		// sees (the same rule the json rider's own validation enforces).
		if l.Proto == ProtoJSON {
			if l.Mode != "" || l.Paths != nil || l.Relay != nil {
				return fmt.Errorf("listeners[%d] (json): mode, paths and relay are ODoH rider settings — the JSON API has no relay role and always runs in target mode", i)
			}
		}
	}
	// The ODoH TLS family has ONE serving site: a standalone odoh entry and
	// an odoh rider on the DoH listener are mutually exclusive (the QUIC and
	// TLCP families are rider-only and unaffected).
	if l := cfg.Listener(ProtoODoH); l != nil {
		if h := cfg.Listener(ProtoHTTPS); h != nil && h.Rider("odoh") != nil {
			return errors.New("listeners: odoh cannot be both a standalone listener and a rider on https — one TLS-family site only")
		}
	}
	if err := validateODoHIdentity(&cfg.Server.Certificate.ODoH); err != nil {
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

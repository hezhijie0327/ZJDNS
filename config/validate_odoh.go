package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"
)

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

// validateODoHIdentity checks the shared ODoH HPKE identity: the optional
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
		if err != nil || d < 0 || (d > 0 && d < DefaultODoHKeyRotationMin) {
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

// validateODoHSite checks one ODoH serving site (a standalone listener
// entry or a rider mount): mode vocabulary, self-path distinctness, and —
// for mounts sharing the ridden listener's path space — relay and configs
// must not shadow the ridden path.  routeODoH matches the relay and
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

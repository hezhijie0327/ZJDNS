package config

import (
	"slices"
	"testing"
)

// TestJSONRiderLegality pins which listeners accept the json rider (every
// HTTP family) and which must not.
func TestJSONRiderLegality(t *testing.T) {
	for _, name := range []string{ProtoHTTPS, ProtoHTTP3, ProtoHTTPTLCP} {
		p, ok := Protocol(name)
		if !ok {
			t.Fatalf("no descriptor for %s", name)
		}
		if !slices.Contains(p.AcceptsRiders, RiderJSON) {
			t.Errorf("%s: AcceptsRiders = %v, want json", name, p.AcceptsRiders)
		}
	}
	for _, name := range []string{ProtoUDP, ProtoTCP, ProtoTLS, ProtoQUIC, ProtoDNSCrypt, ProtoTLCP, ProtoODoH} {
		p, _ := Protocol(name)
		if slices.Contains(p.AcceptsRiders, RiderJSON) {
			t.Errorf("%s: must not accept the json rider", name)
		}
	}
}

// TestJSONPath pins the extra-path derivation: unset is no extra path (the
// DoH path serves), the leading slash is normalized, an explicit path stays.
func TestJSONPath(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"", ""},
		{"resolve", "/resolve"},
		{"/json", "/json"},
	} {
		if got := (&RiderMount{Name: RiderJSON, Path: tc.path}).JSONPath(); got != tc.want {
			t.Errorf("JSONPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestValidateJSONRiderMounts pins the json rider's path rules: the mount
// needs no path (the ridden listener's DoH path serves the JSON form with
// Accept: application/dns-json); an extra path must differ from the ridden
// listener's own path (redundant — that path already serves) and from the
// odoh rider's three paths on the same listener; a setting that belongs to
// another rider is rejected instead of ignored.
func TestValidateJSONRiderMounts(t *testing.T) {
	base := func() *ServerConfig {
		cfg := NewDefaultServerConfig()
		cfg.Server.Certificate.Domain = "test.example.com"
		cfg.Server.Certificate.TLS = TLSCertificate{SelfSigned: true}
		cfg.Server.Listeners = append(cfg.Server.Listeners,
			ListenerConfig{Proto: ProtoHTTPS, Port: "443", Path: DefaultQueryPath})
		return cfg
	}
	tests := []struct {
		name   string
		mutate func(cfg *ServerConfig)
		wantOK bool
	}{
		{"no path (DoH path only)", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON}}
		}, true},
		{"explicit path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON, Path: "/json"}}
		}, true},
		{"path equals the ridden path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON, Path: DefaultQueryPath}}
		}, true},
		{"path equals the ridden path without the slash", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON, Path: "dns-query"}}
		}, true},
		{"no extra path beside a /resolve listener path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Path = DefaultJSONPath
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON}}
		}, true},
		{"collides with the odoh relay path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderODoH}, {Name: RiderJSON, Path: DefaultODoHRelayPath}}
		}, false},
		{"collides with the odoh configs path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderODoH}, {Name: RiderJSON, Path: DefaultODoHConfigsPath}}
		}, false},
		{"equals the odoh target path (media-type dispatched, no conflict)", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{
				{Name: RiderODoH, Paths: &ODoHPaths{TargetPath: "/odoh"}},
				{Name: RiderJSON, Path: "/odoh"},
			}
		}, true},
		{"beside the odoh rider", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderODoH}, {Name: RiderJSON}}
		}, true},
		{"on a non-HTTP listener", func(cfg *ServerConfig) {
			cfg.Listener(ProtoUDP).Riders = []RiderMount{{Name: RiderJSON}}
		}, false},
		{"on the standalone odoh listener", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners,
				ListenerConfig{Proto: ProtoODoH, Port: "8443", Riders: []RiderMount{{Name: RiderJSON}}})
		}, false},
		{"json rider with odoh settings", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON, Mode: ODoHModeDual}}
		}, false},
		{"odoh rider with a path", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderODoH, Path: "/resolve"}}
		}, false},
		{"standalone json listener", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoJSON, Port: "8443"})
		}, true},
		{"standalone json listener beside the rider", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Riders = []RiderMount{{Name: RiderJSON}}
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoJSON, Port: "8443", Path: "/api"})
		}, true},
		{"standalone json listener on an occupied port conflicts", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoJSON, Port: "443"})
		}, false},
		// The standalone json entry has no relay role: ODoH-only settings
		// must fail loudly, not sit silently ignored (the rider's own
		// validation enforces the same rule in the other direction).
		{"standalone json listener with ODoH mode", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{Proto: ProtoJSON, Port: "8444", Mode: "relay"})
		}, false},
		{"standalone json listener with ODoH paths", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{
				Proto: ProtoJSON, Port: "8444",
				Paths: &ODoHPaths{TargetPath: "/dns-query", RelayPath: "/proxy"},
			})
		}, false},
		{"standalone json listener with a relay policy", func(cfg *ServerConfig) {
			cfg.Server.Listeners = append(cfg.Server.Listeners, ListenerConfig{
				Proto: ProtoJSON, Port: "8444",
				Relay: &RelayPolicy{Ports: &RelayPorts{Allow: []RelayPort{{Lo: 443, Hi: 443}}}},
			})
		}, false},
		// The relay policy is the ODoH families' forwarding policy: on any
		// other listener it is validated, then silently never consumed (the
		// sole consumer is the standalone odoh site) — the same
		// silently-ignored-block rule the json entry enforces above.
		{"udp listener with a relay policy", func(cfg *ServerConfig) {
			cfg.Listener(ProtoUDP).Relay = &RelayPolicy{Ports: &RelayPorts{Allow: []RelayPort{{Lo: 443, Hi: 443}}}}
		}, false},
		{"https listener with a relay policy", func(cfg *ServerConfig) {
			cfg.Listener(ProtoHTTPS).Relay = &RelayPolicy{Ports: &RelayPorts{Allow: []RelayPort{{Lo: 443, Hi: 443}}}}
		}, false},
	}
	for _, tc := range tests {
		cfg := base()
		tc.mutate(cfg)
		err := validatePorts(cfg)
		if err == nil {
			err = validateListeners(cfg)
		}
		if tc.wantOK != (err == nil) {
			t.Errorf("%s: validate = %v, want valid=%t", tc.name, err, tc.wantOK)
		}
	}
}

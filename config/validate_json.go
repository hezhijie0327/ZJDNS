package config

import (
	"fmt"
	zdnsutil "zjdns/internal/dnsutil"
)

// validateJSONMount checks one json rider mount.  The API path is matched
// before the ridden listener's DoH handler runs, so it must not equal that
// listener's own path (the rider would swallow every wire query there); the
// Cloudflare-style Accept dispatch on the DoH path needs no path of its own
// and is unaffected.  riddenPath is "" for a listener with no HTTP path of
// its own.
func validateJSONMount(field string, m *RiderMount, riddenPath string) error {
	if riddenPath == "" {
		return nil
	}
	p, doh := m.JSONPath(), zdnsutil.NormalizeHTTPPath(riddenPath, DefaultQueryPath)
	if p == doh {
		return fmt.Errorf("%s: path %q must differ from the ridden listener path %q", field, p, doh)
	}
	return nil
}

// validateJSONRiderPaths checks the json rider's path against the odoh
// rider's three endpoint paths on the same listener: both riders match by
// path ahead of the DoH handler, so a collision makes the shadowed endpoint
// unreachable.
func validateJSONRiderPaths(field string, json, odoh *RiderMount) error {
	p := json.JSONPath()
	for _, o := range []struct{ path, name string }{
		{zdnsutil.NormalizeHTTPPath(odoh.targetPath(), ""), "paths.target"},
		{zdnsutil.NormalizeHTTPPath(odoh.relayPath(), ""), "paths.relay"},
		{zdnsutil.NormalizeHTTPPath(odoh.configsPath(), ""), "paths.configs"},
	} {
		if p == o.path {
			return fmt.Errorf("%s: rider json path %q collides with the odoh rider's %s", field, p, o.name)
		}
	}
	return nil
}

// validateRiderSettings rejects settings that belong to another rider: a
// silently ignored block is a misconfiguration the operator never sees.
func validateRiderSettings(field string, m *RiderMount) error {
	if m.Name == RiderJSON {
		if m.Mode != "" || m.Paths != nil || m.Relay != nil {
			return fmt.Errorf("%s: mode, paths and relay apply to the odoh rider only", field)
		}
		return nil
	}
	if m.Path != "" {
		return fmt.Errorf("%s: path applies to the json rider only", field)
	}
	return nil
}

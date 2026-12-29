package config

import (
	"fmt"
	zdnsutil "zjdns/internal/dnsutil"
)

// validateJSONMount checks one json rider mount.  The ridden listener's DoH
// path already serves the JSON form (Accept: application/dns-json is the one
// dispatcher), so an extra path equal to it is a redundant setting — reject
// it — and any other collision with the DoH path space is already the
// DoH endpoint's own.  riddenPath is "" for a listener with no HTTP path of
// its own.
func validateJSONMount(field string, m *RiderMount, riddenPath string) error {
	p := m.JSONPath()
	if p == "" || riddenPath == "" {
		return nil
	}
	if doh := zdnsutil.NormalizeHTTPPath(riddenPath, DefaultQueryPath); p == doh {
		return fmt.Errorf("%s: path %q equals the ridden listener path (the DoH path already serves the JSON form)", field, p)
	}
	return nil
}

// validateJSONRiderPaths checks the json rider's extra path against the odoh
// rider's three endpoint paths on the same listener: the odoh relay and
// configs endpoints are matched by path ahead of the DoH handler, so a
// collision makes the shadowed endpoint unreachable.
func validateJSONRiderPaths(field string, json, odoh *RiderMount) error {
	p := json.JSONPath()
	if p == "" {
		return nil
	}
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

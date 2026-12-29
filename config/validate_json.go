package config

import (
	"fmt"
	zdnsutil "zjdns/internal/dnsutil"
)

// validateJSONRiderPaths checks the json rider's extra path against the odoh
// rider's path-claimed endpoints on the same listener: the odoh relay and
// configs endpoints claim their path for every method ahead of the DoH
// handler, so a collision makes the JSON endpoint unreachable.  The odoh
// target path is media-type dispatched (POST + oblivious-dns-message) and
// never competes with a GET carrying Accept: application/dns-json, and an
// extra path equal to the ridden listener's own path is simply the same
// endpoint.
func validateJSONRiderPaths(field string, json, odoh *RiderMount) error {
	p := json.JSONPath()
	if p == "" {
		return nil
	}
	for _, o := range []struct{ path, name string }{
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

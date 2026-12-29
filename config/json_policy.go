package config

import (
	zdnsutil "zjdns/internal/dnsutil"
)

// JSONPolicy holds the JSON API's serving settings, flattened into its
// parent JSON the way ODoHPolicy is: a `json` rider mount carries its
// optional extra API path here.  The ridden listener's own DoH path (default
// /dns-query) always serves the JSON form — Accept: application/dns-json is
// the one dispatcher — so the mount needs no settings at all; the standalone
// `json` listener entry's API path is the listener's own path key
// (ListenerConfig.Path, default /dns-query like any HTTP-family listener).
type JSONPolicy struct {
	// Path is an optional extra API path on the ridden listener (e.g.
	// /resolve for Google-style clients; the leading slash is normalized).
	// Empty = the DoH path is the only endpoint; both paths require
	// Accept: application/dns-json.
	Path string `json:"path,omitzero"`
}

// JSONPath returns the extra API path — "" when unset, the leading slash
// normalized otherwise.
func (p *JSONPolicy) JSONPath() string {
	return zdnsutil.NormalizeHTTPPath(p.Path, "")
}

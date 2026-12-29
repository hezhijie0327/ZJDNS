package config

import (
	zdnsutil "zjdns/internal/dnsutil"
)

// JSONPolicy holds the JSON API's serving settings, flattened into its
// parent JSON the way ODoHPolicy is: a `json` rider mount carries its API
// path here.  The standalone `json` listener entry needs no policy block —
// its one setting is the listener's own path key (ListenerConfig.Path),
// exactly the DoH listeners'.
type JSONPolicy struct {
	// Path is the API path on the ridden listener (default /resolve,
	// JSONPath applies it).  Path-dispatched — the Google Public DNS
	// form; the Cloudflare form (the ridden listener's DoH path with
	// Accept: application/dns-json) needs no path of its own.
	Path string `json:"path,omitzero"`
}

// JSONPath returns the API path — the DefaultJSONPath default applied and
// the leading slash normalized.
func (p *JSONPolicy) JSONPath() string {
	return zdnsutil.NormalizeHTTPPath(p.Path, DefaultJSONPath)
}

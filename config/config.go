// Package config provides configuration types.

package config

import (
	"fmt"
	"net"
	zdnsutil "zjdns/internal/dnsutil"
)

// ServerConfig is the top-level configuration structure for the DNS server.
type ServerConfig struct {
	Server   ServerSettings   `json:"server"`
	Upstream []UpstreamServer `json:"upstreams,omitzero"`
	Zone     []ZoneRule       `json:"zone,omitzero"`
	RuleSet  []RuleSet        `json:"rulesets,omitzero"`
}

// ServerSettings contains the server runtime settings and feature flags.
type ServerSettings struct {
	Pprof       string              `json:"pprof,omitzero"`
	LogLevel    string              `json:"log_level,omitzero"`
	Listeners   []ListenerConfig    `json:"listeners,omitzero"`
	Certificate CertificateSettings `json:"certificate,omitzero"`
	Features    FeatureFlags        `json:"features,omitzero"`
	// TrustedProxies lists reverse-proxy addresses (CIDR blocks or bare
	// IPs) for the HTTP-based listeners (DoH, DoH3, HTTPTLCP).  When the
	// direct peer falls inside one of these networks, the client IP is
	// taken from the CF-Connecting-IP, True-Client-IP, X-Real-IP, or
	// X-Forwarded-For header (in that order) instead of the socket
	// address.  Empty (default) keeps the socket address — headers are
	// never trusted.
	TrustedProxies []string `json:"trusted_proxies,omitzero"`
	// ACL is the IP-based access control list for the query pipeline; see
	// ACLSettings for the deny/allowlist semantics.  Empty (default)
	// allows everything.
	ACL ACLSettings `json:"acl,omitzero"`
}

// ListenerConfig declares one inbound listener: which protocol, where to
// bind, and which riders to mount.  Two listeners may share one port when
// the protocol descriptors admit it (record-layer or first-datagram demux)
// — see ProtocolDescriptor.Shares.  Riding is explicit: an odoh entry on
// its own port is a standalone listener; an odoh rider mounted on a DoH
// listener serves the family over that listener's record layer.
type ListenerConfig struct {
	// Proto selects the protocol (config.Protocol descriptor name, e.g.
	// "udp", "doh" family names are the descriptor names: "https", "http3",
	// "http-tlcp"...).
	Proto string `json:"proto"`
	// Port to bind.  Empty applies the descriptor default (53/853/443 per
	// protocol).
	Port string `json:"port,omitzero"`
	// Path is the HTTP query path for HTTP-family listeners (DoH, DoH3,
	// HTTP-over-TLCP, standalone ODoH; default /dns-query) and the API
	// path of the standalone JSON API listener (default /dns-query).
	Path string `json:"path,omitzero"`
	// Riders mounts rider services onto the listener (HTTP families only —
	// see ProtocolDescriptor.AcceptsRiders).  Each mount carries its own
	// settings, so the same rider may serve differently per family.
	Riders []RiderMount `json:"riders,omitzero"`
	// Relay carries the relay role's forwarding policy — the standalone
	// odoh entry's relay half (the dnscrypt listener's anonymized rider
	// carries its own on the mount; pointer = relay serving enabled,
	// project pattern).  The relayed payload stays opaque; the policy
	// gates the target.
	Relay *RelayPolicy `json:"relay,omitzero"`

	// ODoHPolicy carries the standalone odoh listener's serving settings.
	ODoHPolicy `json:",omitzero"`
}

// RiderMount mounts one rider service on a listener.  Name selects the
// rider ("odoh", "anonymized" and "json" today); the settings blocks are
// rider-specific, flattened policy structs validated per name.
type RiderMount struct {
	// Name is the rider key (ProtocolDescriptor.AcceptsRiders vocabulary).
	Name string `json:"name"`

	// JSONPolicy carries the json rider's serving settings (its API path)
	// for this mount.
	JSONPolicy `json:",omitzero"`

	// ODoHPolicy carries the odoh rider's serving settings (mode + the
	// three endpoint paths) for this mount.
	ODoHPolicy `json:",omitzero"`

	// Relay carries the anonymized DNSCrypt rider's target policy (and the
	// odoh relay's forwarding policy — one shared vocabulary).  Pointer =
	// relay serving enabled on this mount, project pattern.
	Relay *RelayPolicy `json:"relay,omitzero"`
}

// ParsedTrustedProxies parses ServerSettings.TrustedProxies into networks.
// Returns nil for an empty list.
func (s *ServerSettings) ParsedTrustedProxies() ([]*net.IPNet, error) {
	nets, err := zdnsutil.ParseIPNets(s.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	return nets, nil
}

// Listener returns the listener entry for proto, or nil.
func (c *ServerConfig) Listener(proto string) *ListenerConfig {
	for i := range c.Server.Listeners {
		if c.Server.Listeners[i].Proto == proto {
			return &c.Server.Listeners[i]
		}
	}
	return nil
}

// Rider returns the named rider mount on the listener entry, or nil.
func (l *ListenerConfig) Rider(name string) *RiderMount {
	for i := range l.Riders {
		if l.Riders[i].Name == name {
			return &l.Riders[i]
		}
	}
	return nil
}

// ListenerPort returns the effective bind port for proto — the descriptor
// default applied when the entry omits port, "" when the listener is
// absent.  Nil-safe for call sites that check enablement by emptiness.
func (c *ServerConfig) ListenerPort(proto string) string {
	l := c.Listener(proto)
	if l == nil {
		return ""
	}
	if l.Port != "" {
		return l.Port
	}
	if d, ok := Protocol(proto); ok {
		return d.DefaultPort
	}
	return ""
}

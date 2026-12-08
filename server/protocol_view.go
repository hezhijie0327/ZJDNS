// TRANSIENT: per-listener lookup view over the declarative listener table,
// shaped for the pre-Supervisor wiring (initProtocolListeners still reads
// per-protocol ports/blocks).  Dies with the P4/P5 listener rebuild — the
// wiring then consumes config.ListenerConfig directly.

package server

import (
	"zjdns/config"
)

// legacyEndpoint mirrors the old HTTP endpoint pair (port + query path).
type legacyEndpoint struct {
	Port     string
	Endpoint string
}

// legacyODoH mirrors the old per-family oDoH block (port + serving policy).
type legacyODoH struct {
	Port               string
	TargetPath         string
	RelayPath          string
	ConfigsPath        string
	Mode               string
	RelayAllowPrivate  bool
	RelaySkipTLSVerify bool
	RelayAllowPorts    []int
}

// legacyProtocol mirrors the old per-protocol settings struct; every field
// is derived from server.listeners[] (entry present = enabled; port falls
// back to the descriptor default).
type legacyProtocol struct {
	UDP      string
	TCP      string
	TLS      string
	QUIC     string
	DTLS     string
	DTLCP    string
	DNSCrypt string
	TLCP     string

	HTTPS    legacyEndpoint
	HTTP3    legacyEndpoint
	HTTPTLCP legacyEndpoint

	ODOH     legacyODoH
	ODOH3    legacyODoH
	ODOHTLCP legacyODoH

	// AnonymizedRelay is the dnscrypt listener's relay policy (nil = off).
	AnonymizedRelay *config.Anonymized
}

// legacyProtocolOf derives the view.  oDoH families: a standalone odoh
// entry fills ODOH with its own port; an odoh rider mounted on https /
// http3 / http-tlcp fills the matching family with the ridden port.
func legacyProtocolOf(cfg *config.ServerConfig) *legacyProtocol {
	p := &legacyProtocol{}
	portOf := func(proto string) (string, bool) {
		l := cfg.Listener(proto)
		if l == nil {
			return "", false
		}
		d, ok := config.Protocol(proto)
		if !ok {
			return "", false
		}
		port := l.Port
		if port == "" {
			port = d.DefaultPort
		}
		return port, true
	}
	endpointOf := func(proto string) (legacyEndpoint, bool) {
		l := cfg.Listener(proto)
		if l == nil {
			return legacyEndpoint{}, false
		}
		port, _ := portOf(proto)
		ep := l.Path
		if ep == "" {
			ep = config.DefaultQueryPath
		}
		return legacyEndpoint{Port: port, Endpoint: ep}, true
	}
	p.UDP, _ = portOf(config.ProtoUDP)
	p.TCP, _ = portOf(config.ProtoTCP)
	p.TLS, _ = portOf(config.ProtoTLS)
	p.QUIC, _ = portOf(config.ProtoQUIC)
	p.DTLS, _ = portOf(config.ProtoDTLS)
	p.DTLCP, _ = portOf(config.ProtoDTLCP)
	p.DNSCrypt, _ = portOf(config.ProtoDNSCrypt)
	p.TLCP, _ = portOf(config.ProtoTLCP)
	p.HTTPS, _ = endpointOf(config.ProtoHTTPS)
	p.HTTP3, _ = endpointOf(config.ProtoHTTP3)
	p.HTTPTLCP, _ = endpointOf(config.ProtoHTTPTLCP)

	if l := cfg.Listener(config.ProtoODOH); l != nil {
		port, _ := portOf(config.ProtoODOH)
		p.ODOH = odohView(port, &l.ODoHPolicy)
	}
	odohFamily := func(proto string, dst *legacyODoH) {
		l := cfg.Listener(proto)
		if l == nil {
			return
		}
		m := l.Rider("odoh")
		if m == nil {
			return
		}
		port, _ := portOf(proto)
		*dst = odohView(port, &m.ODoHPolicy)
	}
	odohFamily(config.ProtoHTTPS, &p.ODOH)
	odohFamily(config.ProtoHTTP3, &p.ODOH3)
	odohFamily(config.ProtoHTTPTLCP, &p.ODOHTLCP)

	if l := cfg.Listener(config.ProtoDNSCrypt); l != nil {
		p.AnonymizedRelay = l.AnonymizedRelay
	}
	return p
}

// odohView flattens a serving policy under a port.
func odohView(port string, pol *config.ODoHPolicy) legacyODoH {
	return legacyODoH{
		Port:               port,
		TargetPath:         pol.TargetPath,
		RelayPath:          pol.RelayPath,
		ConfigsPath:        pol.ConfigsPath,
		Mode:               pol.Mode,
		RelayAllowPrivate:  pol.RelayAllowPrivate,
		RelaySkipTLSVerify: pol.RelaySkipTLSVerify,
		RelayAllowPorts:    pol.RelayAllowPorts,
	}
}

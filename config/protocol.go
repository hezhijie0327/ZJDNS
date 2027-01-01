// The single protocol vocabulary: every protocol name the server knows is
// one descriptor here.  Validation (port conflicts, rider legality, secure
// classification) and assembly (listener construction, demux groups, shared
// port derivation) both consume this table — there is no second place that
// hardcodes protocol knowledge.

package config

import (
	"slices"
	"strings"
)

// ProtocolDescriptor describes one protocol name: how it listens, how it is
// dialed, and which other listeners may share its sockets.
//
// A protocol may appear as a listener (server.listeners[].proto), as an
// upstream transport (upstreams[].proto), or both — dnscrypt-tcp and the
// odoh3/odoh-tlcp client hops are transport-only, recursive is
// transport-only, odoh and json are both (standalone listener or rider on
// an HTTP-family listener).
type ProtocolDescriptor struct {
	// Name is the protocol string used in config and stamps.
	Name string
	// Sockets lists the socket kinds the listener binds.  DNSCrypt binds
	// UDP and TCP on one port; everything else binds one.  Transport-only
	// entries leave this empty.
	Sockets []string
	// Secure marks an encrypted upstream transport — the class that skips
	// plain-DNS handling and carries server_name/TLS semantics.
	Secure bool
	// Listener reports whether the name is valid in server.listeners[].
	IsListener bool
	// Transport reports whether the name is valid in upstreams[].proto.
	IsTransport bool
	// DefaultPort is the listener default when an entry omits port.
	DefaultPort string
	// NextProtos is the ALPN the listener offers (nil = not TLS-based).
	NextProtos []string
	// DDRAlpn is the alpn= value advertised in DDR SVCB records (RFC 9462;
	// nil = protocol is not advertised).  Distinct from NextProtos: DoH
	// negotiates h2+http/1.1 but advertises h2 alone.
	DDRAlpn []string
	// Shares maps socket → listener protocols that may demux on the same
	// port and socket.  Symmetric: if A lists B, B lists A (checked at
	// init).  Group membership is any-subset — two protocols may share a
	// port only if BOTH list each other here.
	Shares map[string][]string
	// Incompatible lists listener protocols that must never share this
	// protocol's port even when Shares would admit them — QUIC (DoQ) and
	// HTTP/3 are both QUIC at the byte level and cannot demux.
	Incompatible []string
	// AcceptsRiders lists rider names the listener can mount (empty = no
	// rider support).  Rider settings ride the mount entry in
	// server.listeners[].riders.
	AcceptsRiders []string
	// Owner names the protocol package that builds the listener
	// ("plain" | "tls" | "tlcp" | "dnscrypt") — the assembly dispatch key.
	Owner string
	// CertID names the certificate block the listener consumes
	// ("tls" | "tlcp" | "dnscrypt"; empty = no certificate).  Validation
	// rejects enabling a listener whose certificate block is unconfigured,
	// instead of the listener silently not starting.
	CertID string
}

// Socket names for ProtocolDescriptor.Sockets and Shares keys.  QUIC-based
// listeners (DoQ, DoH3) bind UDP sockets — "quic" is not a socket, it is a
// protocol property.
const (
	SocketUDP = "udp"
	SocketTCP = "tcp"
)

// protocolDescriptors is the table.  Keep entries sorted by name for
// readable diffs; Protocols/ListenerProtocols/TransportProtocols expose
// deterministic views.
var protocolDescriptors = map[string]*ProtocolDescriptor{
	ProtoUDP: {
		Name: ProtoUDP, Sockets: []string{SocketUDP},
		IsListener: true, IsTransport: true, DefaultPort: DefaultUDPPort, Owner: "plain",
	},
	ProtoTCP: {
		Name: ProtoTCP, Sockets: []string{SocketTCP},
		IsListener: true, IsTransport: true, DefaultPort: DefaultTCPPort, Owner: "plain",
	},
	ProtoTLS: {
		Name: ProtoTLS, Sockets: []string{SocketTCP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultTLSPort,
		NextProtos: NextProtoDOT,
		Shares:     map[string][]string{SocketTCP: {ProtoTLCP}},
		DDRAlpn:    []string{"dot"},
		Owner:      "tls",
	},
	ProtoQUIC: {
		Name: ProtoQUIC, Sockets: []string{SocketUDP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultQUICPort,
		NextProtos:   NextProtoDOQ,
		Shares:       map[string][]string{SocketUDP: {ProtoDTLS, ProtoDTLCP, ProtoDNSCrypt}},
		Incompatible: []string{ProtoHTTP3},
		DDRAlpn:      []string{"doq"},
		Owner:        "tls",
	},
	ProtoHTTPS: {
		Name: ProtoHTTPS, Sockets: []string{SocketTCP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultHTTPSPort,
		NextProtos: NextProtoDOH,
		Shares:     map[string][]string{SocketTCP: {ProtoHTTPTLCP, ProtoDNSCrypt}},
		// (Anchor of the TCP 443 demux group: the other members list only
		// HTTPS — without a configured DoH listener no 443 group exists.)
		DDRAlpn:       []string{"h2"},
		AcceptsRiders: []string{"odoh", "json"},
		Owner:         "tls",
	},
	ProtoHTTP3: {
		Name: ProtoHTTP3, Sockets: []string{SocketUDP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultHTTP3Port,
		NextProtos:    NextProtoDOH3,
		Shares:        map[string][]string{SocketUDP: {ProtoDTLS, ProtoDTLCP, ProtoDNSCrypt}},
		Incompatible:  []string{ProtoQUIC},
		DDRAlpn:       []string{"h3"},
		AcceptsRiders: []string{"odoh", "json"},
		Owner:         "tls",
	},
	ProtoDTLS: {
		Name: ProtoDTLS, Sockets: []string{SocketUDP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultDTLSPort,
		Shares: map[string][]string{SocketUDP: {ProtoQUIC, ProtoDTLCP, ProtoDNSCrypt, ProtoHTTP3}},
		// No DDR ALPN: RFC 9461 §4.1 registers "dot" for DoT over TCP (RFC
		// 7858) — a UDP-only DTLS endpoint advertising it would send DoT
		// clients to a port where no TCP listener exists, and DTLS has no
		// registered ALPN of its own.
		DDRAlpn: nil,
		Owner:   "tls",
	},
	ProtoTLCP: {
		Name: ProtoTLCP, Sockets: []string{SocketTCP}, Secure: true, CertID: "tlcp",
		IsListener: true, IsTransport: true, DefaultPort: DefaultTLCPPort,
		NextProtos: NextProtoDOT,
		Shares:     map[string][]string{SocketTCP: {ProtoTLS}},
		// No DDR ALPN of its own: a standalone TLCP port cannot serve the
		// standard-TLS "dot" clients the record would attract — when TLCP
		// shares a port with real DoT (ProtoTLS), that descriptor supplies
		// the "dot" aggregation.
		DDRAlpn: nil,
		Owner:   "tlcp",
	},
	ProtoHTTPTLCP: {
		Name: ProtoHTTPTLCP, Sockets: []string{SocketTCP}, Secure: true, CertID: "tlcp",
		IsListener: true, IsTransport: true, DefaultPort: DefaultHTTPTLCPPort,
		NextProtos:    NextProtoHTTPTLCP,
		Shares:        map[string][]string{SocketTCP: {ProtoHTTPS}},
		AcceptsRiders: []string{"odoh", "json"},
		Owner:         "tlcp",
	},
	ProtoDTLCP: {
		Name: ProtoDTLCP, Sockets: []string{SocketUDP}, Secure: true, CertID: "tlcp",
		IsListener: true, IsTransport: true, DefaultPort: DefaultDTLCPPort,
		Shares: map[string][]string{SocketUDP: {ProtoQUIC, ProtoDTLS, ProtoDNSCrypt, ProtoHTTP3}},
		// No DDR ALPN — same RFC 9461 §4.1 rule as DTLS, and a standard-TLS
		// "dot" client could not complete the TLCP handshake besides.
		DDRAlpn: nil,
		Owner:   "tlcp",
	},
	ProtoDNSCrypt: {
		// The DNSCrypt listener binds UDP and TCP on one port; the TCP side
		// joins the 443 record-layer/length-prefix demux group, the UDP side
		// the first-datagram group.
		Name: ProtoDNSCrypt, Sockets: []string{SocketUDP, SocketTCP}, Secure: true, CertID: "dnscrypt",
		IsListener: true, IsTransport: true, DefaultPort: DefaultDNSCryptPort,
		Shares: map[string][]string{
			SocketTCP: {ProtoHTTPS},
			SocketUDP: {ProtoQUIC, ProtoDTLS, ProtoDTLCP, ProtoHTTP3},
		},
		// The anonymized rider mounts the Anonymized DNSCrypt relay role
		// (draft-denis-dprive-dnscrypt §10) on this listener — the frame
		// branch is the listener's, so unlike the odoh rider it is not an
		// HTTP middleware; the config vocabulary (mode + RelayPolicy) is
		// the same.
		AcceptsRiders: []string{"anonymized"},
		Owner:         "dnscrypt",
	},
	ProtoODoH: {
		// Standalone-capable TLS listener, or a rider on any HTTP-family
		// listener (family = the mount's record layer).  Riding is declared
		// via riders[] on the ridden listener; a standalone odoh entry
		// conflicts with any other listener on its port (no implicit
		// port-equality ride).
		Name: ProtoODoH, Sockets: []string{SocketTCP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultHTTPSPort,
		NextProtos: NextProtoDOH,
		Owner:      "tls",
	},
	ProtoJSON: {
		// The JSON API: a standalone TLS listener (a dedicated port serving
		// the API without an https listener to ride) and an upstream
		// transport (the JSON API client — an https URL, e.g.
		// https://dns.google/resolve).  No demux partners — a standalone
		// entry conflicts with any other listener on its port — and no DDR
		// ALPN: RFC 9462 advertises RFC 8484 templates, not the JSON API.
		Name: ProtoJSON, Sockets: []string{SocketTCP}, Secure: true, CertID: "tls",
		IsListener: true, IsTransport: true, DefaultPort: DefaultHTTPSPort,
		NextProtos: NextProtoDOH,
		Owner:      "tls",
	},
	ProtoDNSCryptTCP: {
		Name: ProtoDNSCryptTCP, Secure: true, IsTransport: true, Owner: "dnscrypt",
	},
	ProtoJSON3: {
		// The JSON API over HTTP/3 — an upstream transport only (the rider
		// mounts on the http3 listener; there is no standalone json3 entry).
		Name: ProtoJSON3, Secure: true, IsTransport: true, Owner: "tls",
	},
	ProtoJSONTLCP: {
		// The JSON API over HTTP-on-TLCP — an upstream transport only.
		Name: ProtoJSONTLCP, Secure: true, IsTransport: true, Owner: "tlcp",
	},
	ProtoODoH3: {
		Name: ProtoODoH3, Secure: true, IsTransport: true, Owner: "tls",
	},
	ProtoODoHTLCP: {
		Name: ProtoODoHTLCP, Secure: true, IsTransport: true, Owner: "tlcp",
	},
	ProtoRecursive: {
		Name: ProtoRecursive, IsTransport: true, Owner: "recursive",
	},
}

// init verifies table invariants eagerly: descriptor symmetry (Shares lists
// both directions), socket sanity, and name agreement — a malformed entry
// is a programming error, not a runtime condition.
func init() {
	for name, p := range protocolDescriptors {
		if p.Name != name {
			panic("config: protocol descriptor key/name mismatch: " + name)
		}
		if !p.IsListener && !p.IsTransport {
			panic("config: protocol descriptor is neither listener nor transport: " + name)
		}
		for socket, peers := range p.Shares {
			if socket != SocketUDP && socket != SocketTCP {
				panic("config: protocol descriptor " + name + " shares unknown socket " + socket)
			}
			if p.IsListener && !slices.Contains(p.Sockets, socket) {
				panic("config: protocol descriptor " + name + " shares socket " + socket + " it does not bind")
			}
			for _, peer := range peers {
				q, ok := protocolDescriptors[peer]
				if !ok || !q.IsListener {
					panic("config: protocol descriptor " + name + " shares with non-listener " + peer)
				}
				if !slices.Contains(q.Shares[socket], name) {
					panic("config: protocol descriptor symmetry broken: " + peer + " does not list " + name + " on " + socket)
				}
			}
		}
		for _, peer := range p.Incompatible {
			q, ok := protocolDescriptors[peer]
			if !ok || !q.IsListener {
				panic("config: protocol descriptor " + name + " lists non-listener " + peer + " as incompatible")
			}
			if !slices.Contains(q.Incompatible, name) {
				panic("config: protocol descriptor incompatibility not symmetric: " + peer + " vs " + name)
			}
		}
	}
}

// SharesWith reports whether this protocol and peer may coexist on the same
// port and socket: both must list each other, and neither may list the
// other as incompatible.
func (p *ProtocolDescriptor) SharesWith(peer, socket string) bool {
	if slices.Contains(p.Incompatible, peer) {
		return false
	}
	other, ok := protocolDescriptors[peer]
	if !ok {
		return false
	}
	return slices.Contains(p.Shares[socket], peer) && slices.Contains(other.Shares[socket], p.Name)
}

// Protocols returns every descriptor, sorted by name.
func Protocols() []*ProtocolDescriptor {
	out := make([]*ProtocolDescriptor, 0, len(protocolDescriptors))
	for _, p := range protocolDescriptors {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *ProtocolDescriptor) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Protocol returns the descriptor for name.
func Protocol(name string) (*ProtocolDescriptor, bool) {
	p, ok := protocolDescriptors[name]
	return p, ok
}

// ListenerProtocols returns the descriptors valid in server.listeners[].
func ListenerProtocols() []*ProtocolDescriptor {
	var out []*ProtocolDescriptor
	for _, p := range Protocols() {
		if p.IsListener {
			out = append(out, p)
		}
	}
	return out
}

// TransportProtocols returns the descriptors valid in upstreams[].proto.
func TransportProtocols() []*ProtocolDescriptor {
	var out []*ProtocolDescriptor
	for _, p := range Protocols() {
		if p.IsTransport {
			out = append(out, p)
		}
	}
	return out
}

// IsSecureProtocol reports whether name is an encrypted upstream transport.
// The classification lives in protocolDescriptors alone — the upstream
// protocol check derives its accepted set from TransportProtocols() and
// every secure-gate caller reads this, never a private copy.  Unknown
// names are not secure — callers reject them separately.
func IsSecureProtocol(name string) bool {
	d, ok := protocolDescriptors[name]
	return ok && d.Secure
}

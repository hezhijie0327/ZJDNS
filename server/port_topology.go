package server

import (
	"sort"
	"zjdns/config"
)

// portGroup is one bound socket and the listeners resolving onto it.
type portGroup struct {
	socket string
	port   string
	protos []string
}

// portTopology derives the socket/port layout from the declarative
// listener table: group key = "<socket>:<port>".  Load validation
// (config.pairShares) guarantees every ≥2-member group is a legal demux
// topology, so assembly treats membership alone as "the shared Mux owns
// the bind" — no second sharing table exists.
type portTopology struct {
	cfg    *config.ServerConfig
	groups map[string]*portGroup
}

// dnsCryptWiring is the dnscrypt listener's demux participation, decided
// once at assembly.  The shared Mux routes the shared sides; a UDP-only
// share leaves TCP to a standalone TCP-only bind (the certificate fetch
// falls back from UDP to TCP on the dnscrypt port).
type dnsCryptWiring struct {
	tcpShared bool
	udpShared bool
}

// udpSharedOnly reports the TCP-only-bind state.
func (w dnsCryptWiring) udpSharedOnly() bool { return w.udpShared && !w.tcpShared }

// tcpSharedOnly reports the UDP-only-bind state: the shared Manager owns the
// TCP side (dnscrypt riding an HTTPS-anchored group), while the UDP group has
// no other member — without a standalone UDP bind here the protocol's
// primary datagram transport is left unbound and silent.
func (w dnsCryptWiring) tcpSharedOnly() bool { return w.tcpShared && !w.udpShared }

// anyShared reports whether the Mux owns either side.  After the two
// *SharedOnly states are handled, only "both sides shared" reaches it.
func (w dnsCryptWiring) anyShared() bool { return w.tcpShared || w.udpShared }

// listenerTopology derives the topology.  A listener contributes once per
// socket it binds (DNSCrypt feeds both the UDP and TCP groups).
func listenerTopology(cfg *config.ServerConfig) *portTopology {
	t := &portTopology{cfg: cfg, groups: map[string]*portGroup{}}
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := config.Protocol(l.Proto)
		if !ok || !d.IsListener {
			continue
		}
		port := cfg.ListenerPort(l.Proto)
		for _, socket := range d.Sockets {
			key := socket + ":" + port
			g := t.groups[key]
			if g == nil {
				g = &portGroup{socket: socket, port: port}
				t.groups[key] = g
			}
			g.protos = append(g.protos, l.Proto)
		}
	}
	return t
}

// groupOf returns the socket group proto resolves onto (nil = proto not
// configured on that socket).
func (t *portTopology) groupOf(proto, socket string) *portGroup {
	port := t.cfg.ListenerPort(proto)
	if port == "" {
		return nil
	}
	return t.groups[socket+":"+port]
}

// isShared reports whether proto shares its bound port on socket with at
// least one other listener — the demux Mux owns the bind in that case,
// and the protocol's standalone listener skips it.
func (t *portTopology) isShared(proto, socket string) bool {
	g := t.groupOf(proto, socket)
	return g != nil && len(g.protos) > 1
}

// sharedGroups returns the ≥2-member groups on one socket, ordered by port
// for deterministic wiring.
func (t *portTopology) sharedGroups(socket string) []*portGroup {
	var out []*portGroup
	for _, g := range t.groups {
		if g.socket == socket && len(g.protos) > 1 {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].port < out[j].port })
	return out
}

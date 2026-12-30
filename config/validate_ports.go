package config

import (
	"fmt"
	"slices"
)

// portUse records one listener (or pprof) port binding for conflict
// detection.
type portUse struct {
	proto   string
	port    string
	sockets []string
}

// validatePorts checks port syntax for every listener entry and rejects
// port conflicts: two listeners may share a port only when their bound
// socket kinds overlap AND the descriptor table lists them as demux
// partners (config.ProtocolDescriptor.Shares).  The pprof endpoint joins
// the TCP namespace — it never shares.
func validatePorts(cfg *ServerConfig) error {
	uses := make([]portUse, 0, len(cfg.Server.Listeners))
	for i := range cfg.Server.Listeners {
		l := &cfg.Server.Listeners[i]
		d, ok := Protocol(l.Proto)
		if !ok {
			continue // reported by validateListeners
		}
		port := l.Port
		if port == "" {
			port = d.DefaultPort
		}
		canonical, err := validatePort(fmt.Sprintf("listeners[%d] (%s) port", i, l.Proto), port)
		if err != nil {
			return err
		}
		// The conflict gate compares strings — store the canonical form so
		// two spellings of one port cannot form two topology groups.
		l.Port = canonical
		port = canonical
		uses = append(uses, portUse{proto: l.Proto, port: port, sockets: d.Sockets})
	}
	if cfg.Server.Pprof != "" {
		pprofPort, err := validatePort("server.pprof", cfg.Server.Pprof)
		if err != nil {
			return err
		}
		cfg.Server.Pprof = pprofPort
		uses = append(uses, portUse{proto: "pprof", port: pprofPort, sockets: []string{SocketTCP}})
	}
	for i := range uses {
		for j := i + 1; j < len(uses); j++ {
			a, b := uses[i], uses[j]
			if a.port != b.port {
				continue
			}
			common := false
			for _, s := range a.sockets {
				if slices.Contains(b.sockets, s) {
					common = true
					break
				}
			}
			if !common {
				continue
			}
			socket := socketOf(a.sockets, b.sockets)
			if pairShares(uses, a, b, socket) {
				continue
			}
			return fmt.Errorf("listeners: %s and %s both use %s port %s and cannot share it", a.proto, b.proto, socket, a.port)
		}
	}
	return nil
}

// pairShares decides whether a and b may coexist on one port and socket:
// directly (both list each other), or anchored — a third configured
// listener on the same port that both list bridges the pair (the TCP 443
// group is anchored on DoH: http-tlcp and dnscrypt coexist only through a
// configured https listener).  Incompatible is absolute — no anchor
// bridges it (QUIC and HTTP/3 initial datagrams are byte-identical; no
// demux can tell them apart, even with DNSCrypt on the same port).
func pairShares(uses []portUse, a, b portUse, socket string) bool {
	da, ok := Protocol(a.proto)
	if !ok {
		return false
	}
	db, _ := Protocol(b.proto)
	if da.SharesWith(b.proto, socket) {
		return true
	}
	if slices.Contains(da.Incompatible, b.proto) ||
		(db != nil && slices.Contains(db.Incompatible, a.proto)) {
		return false
	}
	for _, c := range uses {
		if c.port != a.port || !slices.Contains(c.sockets, socket) {
			continue
		}
		if slices.Contains(da.Shares[socket], c.proto) &&
			db != nil && slices.Contains(db.Shares[socket], c.proto) {
			return true
		}
	}
	return false
}

// socketOf returns the first socket kind two listeners both bind (the
// caller has already established the sets intersect).
func socketOf(a, b []string) string {
	for _, s := range a {
		if slices.Contains(b, s) {
			return s
		}
	}
	return SocketTCP
}

// listenerCertEnabled reports whether any enabled listener consumes the
// named certificate block (descriptor CertID: "tls" | "tlcp" | "dnscrypt").
func listenerCertEnabled(cfg *ServerConfig, certID string) bool {
	for i := range cfg.Server.Listeners {
		if d, ok := Protocol(cfg.Server.Listeners[i].Proto); ok && d.CertID == certID {
			return true
		}
	}
	return false
}

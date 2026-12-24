package server

import (
	"testing"
	"zjdns/config"
)

// buildWiring derives the dnscrypt demux participation for a listener table.
func buildWiring(t *testing.T, listeners ...config.ListenerConfig) dnsCryptWiring {
	t.Helper()
	cfg := &config.ServerConfig{Server: config.ServerSettings{Listeners: listeners}}
	dc := dnsCryptWiring{
		tcpShared: cfgPortTopology(t, cfg).isShared(config.ProtoDNSCrypt, config.SocketTCP),
		udpShared: cfgPortTopology(t, cfg).isShared(config.ProtoDNSCrypt, config.SocketUDP),
	}
	return dc
}

func cfgPortTopology(t *testing.T, cfg *config.ServerConfig) *portTopology {
	t.Helper()
	return listenerTopology(cfg)
}

// The four dnscrypt demux states each leave every socket with exactly one
// owner: the Mux binds shared sides, the standalone listener binds the rest.
// The tcpSharedOnly state was silently missing — a dnscrypt listener riding
// an HTTPS-anchored TCP group left its UDP side unbound (nobody started a
// datagram loop, no log named the gap).
func TestDNSCryptWiringStates(t *testing.T) {
	t.Run("udp shared only → TCP-only bind", func(t *testing.T) {
		// dnscrypt shares UDP 443 with QUIC; the TCP group has one member.
		dc := buildWiring(t,
			config.ListenerConfig{Proto: config.ProtoQUIC, Port: "443"},
			config.ListenerConfig{Proto: config.ProtoDNSCrypt, Port: "443"},
		)
		if !dc.udpSharedOnly() {
			t.Fatalf("want udpSharedOnly (Mux owns UDP, standalone binds TCP), got tcpShared=%t udpShared=%t", dc.tcpShared, dc.udpShared)
		}
	})
	t.Run("tcp shared only → UDP-only bind", func(t *testing.T) {
		// dnscrypt rides the HTTPS-anchored TCP 443 star; the UDP group has
		// one member.  HTTPS never binds UDP, so nothing else owns it.
		dc := buildWiring(t,
			config.ListenerConfig{Proto: config.ProtoHTTPS, Port: "443"},
			config.ListenerConfig{Proto: config.ProtoDNSCrypt, Port: "443"},
		)
		if !dc.tcpSharedOnly() {
			t.Fatalf("want tcpSharedOnly (Mux owns TCP, standalone binds UDP), got tcpShared=%t udpShared=%t", dc.tcpShared, dc.udpShared)
		}
	})
	t.Run("both shared → Mux owns both", func(t *testing.T) {
		dc := buildWiring(t,
			config.ListenerConfig{Proto: config.ProtoHTTPS, Port: "443"},
			config.ListenerConfig{Proto: config.ProtoQUIC, Port: "443"},
			config.ListenerConfig{Proto: config.ProtoDNSCrypt, Port: "443"},
		)
		if dc.udpSharedOnly() || dc.tcpSharedOnly() {
			t.Fatal("mixed-only state fired with both sides shared")
		}
		if !dc.anyShared() {
			t.Fatal("want anyShared true")
		}
	})
	t.Run("standalone → full bind", func(t *testing.T) {
		dc := buildWiring(t, config.ListenerConfig{Proto: config.ProtoDNSCrypt, Port: "8443"})
		if dc.anyShared() {
			t.Fatalf("standalone dnscrypt read as shared (tcpShared=%t udpShared=%t)", dc.tcpShared, dc.udpShared)
		}
	})
}

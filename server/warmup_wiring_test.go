package server

import (
	"testing"
	"zjdns/config"
	"zjdns/server/transport"

	dnsmw "zjdns/server/transport/middleware"
)

// The defense composition wraps every line in middleware that forwards
// Exchange only; the line's Warmer capability must survive the wrapping or
// WarmUpConnections silently no-ops for every secure upstream (every cold
// query pays the handshake, every dnscrypt upstream a certificate fetch).
// NewStack's factories need no network — the lines' clients dial lazily.
func TestComposeStackPreservesWarmerCapability(t *testing.T) {
	s := transport.NewStack()
	defer s.Close()
	dnsmw.ComposeStack(s)

	for _, name := range []string{config.ProtoTLS, config.ProtoDNSCrypt, config.ProtoODoH} {
		line := s.Line(name)
		if line == nil {
			t.Fatalf("line %s missing from the composed stack", name)
		}
		if _, ok := transport.WarmerFor(line); !ok {
			t.Fatalf("%s line lost its Warmer capability under the defense composition — connection pre-warm is dead", name)
		}
	}
	// A line with no warmer stays honest: the walk reports the gap instead
	// of hiding it behind the wrappers (warmup.go logs it at Debug).  DTLS
	// rides the tls-family lineTransport, whose WarmUp case no-ops for it.
	for _, name := range []string{config.ProtoTLCP, config.ProtoUDP, config.ProtoTCP} {
		if _, ok := transport.WarmerFor(s.Line(name)); ok {
			t.Fatalf("%s line unexpectedly reports a Warmer capability", name)
		}
	}
}

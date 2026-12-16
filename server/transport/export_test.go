package transport

import (
	"zjdns/config"
	"zjdns/server/proxy"
)

// Test-export surface for the external stack tests (transport_test): the
// line map is internal by design; the middleware composition and the tests
// read it through this accessor.

// StackLines returns the composed line map.
func StackLines(s *Stack) map[string]Transport {
	return s.lines
}

// StackProxyDialer exposes the proxy dialer seam for the fail-closed tests.
func StackProxyDialer(s *Stack, server *config.UpstreamServer) proxy.Dialer {
	return s.proxyDialer(server)
}

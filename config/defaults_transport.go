// Outbound HTTP client budgets for the DoH transports: the http.Transport
// fields a hung upstream previously left unbounded (the 9 s query timeout
// was the only bound) or inherited from unrelated defaults.

package config

import "time"

const (
	// DefaultHTTPClientHandshakeTimeout bounds the TLS handshake of the
	// outbound DoH transport (net/http never applies its own
	// TLSHandshakeTimeout when a custom DialTLSContext is set — explicit is
	// still cheaper than relying on the query timeout).
	DefaultHTTPClientHandshakeTimeout = 10 * time.Second
	// DefaultHTTPClientIdleTimeout retires idle outbound DoH connections.
	DefaultHTTPClientIdleTimeout = 90 * time.Second
	// DefaultHTTPClientMaxConnsPerHost caps concurrent connections of the
	// outbound DoH transport per host.
	DefaultHTTPClientMaxConnsPerHost = 8
	// DefaultHTTPClientResponseHeaderTimeout bounds the wait for response
	// headers — a hung upstream must not ride out the whole query budget
	// before the request fails.
	DefaultHTTPClientResponseHeaderTimeout = 10 * time.Second
)

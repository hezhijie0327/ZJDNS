// The standalone ODoH TLS listener: the TLS family's first-class Listener
// for when the family does not ride a DoH listener (validation makes the
// standalone entry and an odoh rider on https mutually exclusive — one
// serving site).  The listener mechanics are the tls package's
// StandaloneHTTPS (shared with the JSON API's standalone site); this file
// pins the ODoH identity on it.

package odoh

import (
	"net/http"
	"zjdns/server/protocol/tls"

	eTLS "gitlab.com/go-extension/tls"
)

// Standalone serves the ODoH TLS family on a dedicated eTLS listener.
type Standalone = tls.StandaloneHTTPS

// NewStandalone assembles the listener: port, the service's standalone
// handler, and the DoH-grade TLS config cloned by the tls server
// (NextProtos h2/http-1.1 + handshake logging).
func NewStandalone(port string, handler http.Handler, tlsConfig *eTLS.Config) *Standalone {
	return tls.NewStandaloneHTTPS("odoh", "ODoH", port, handler, tlsConfig)
}

// oDoH over TLCP (RFC 9230): the odoh_tlcp transport family rides the
// HTTP-over-TLCP DoH handler.  The wiring injects the oDoH routing as a
// plain HTTP middleware (built by the shared service in
// server/protocol/odoh — one HPKE identity across the TLS, QUIC, and TLCP
// families); this package owns the integration point: the DoH handler is
// wrapped with that middleware so oDoH requests are routed by path and
// media type before DoH parsing.  The TLCP package never touches oDoH
// state — it only sees a plain middleware function.

package tlcp

import "net/http"

// applyODOH wraps the HTTP-over-TLCP DoH handler with the injected oDoH
// middleware (nil middleware = oDoH off on this listener).
func applyODOH(middleware func(http.Handler) http.Handler, next http.Handler) http.Handler {
	if middleware == nil {
		return next
	}
	return middleware(next)
}

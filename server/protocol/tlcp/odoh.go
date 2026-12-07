// oDoH over TLCP (RFC 9230): the odoh_tlcp transport family rides the
// HTTP-over-TLCP DoH handler.  The wiring injects the shared oDoH service
// (server/protocol/odoh — one HPKE identity across the TLS, QUIC, and TLCP
// families); this package owns the integration point: the DoH handler is
// wrapped with the service's TLCP middleware so oDoH requests are routed by
// path and media type before DoH parsing.  The TLCP package never touches
// oDoH state — it only hands the service its listener's handler.

package tlcp

import (
	"net/http"

	odohsvc "zjdns/server/protocol/odoh"
)

// wrapODOH wraps the HTTP-over-TLCP DoH handler with the injected oDoH
// service's TLCP middleware (nil service = oDoH off on this listener).
func wrapODOH(svc *odohsvc.Service, next http.Handler) http.Handler {
	if svc == nil {
		return next
	}
	return svc.TLCPMiddleware(next)
}

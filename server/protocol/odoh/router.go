// Routing: ServeHTTP integration for the riding families (TLS via the DoH
// handler, QUIC via the DoH3 handler), the middleware the wiring hands to
// the HTTP-over-TLCP server, and the handler for the standalone TLS
// listener.

package odoh

import (
	"net/http"
	"zjdns/config"
	"zjdns/internal/odoh"
)

// serve routes r within family f's path space: the target query endpoint,
// the relay forwarding endpoint, and the well-known key config endpoint.
func (s *Service) serve(w http.ResponseWriter, r *http.Request, f *family) {
	switch r.URL.Path {
	case f.targetPath:
		if s.targetRing() == nil {
			http.NotFound(w, r)
			return
		}
		s.serveQuery(w, r, f)
	case f.relayPath:
		if f.relayClient == nil {
			http.NotFound(w, r)
			return
		}
		s.serveRelay(w, r, f)
	case f.configsPath:
		if s.configs == nil {
			http.NotFound(w, r)
			return
		}
		s.serveConfigs(w, r)
	default:
		http.NotFound(w, r)
	}
}

// Route serves r with the TLS (quic=false) or QUIC (quic=true) family's
// handlers when it is an oDoH request and reports whether it did.  Nil-safe:
// a nil service (no family configured) never routes.
func (s *Service) Route(w http.ResponseWriter, r *http.Request, quic bool) bool {
	if s == nil {
		return false
	}
	f := s.tlsFamily
	if quic {
		f = s.quicFamily
	}
	if f == nil || !f.rides {
		return false
	}
	return s.routeFamily(w, r, f)
}

// TLCPMiddleware wraps next — the DoH-TLCP handler — so that oDoH requests
// are served by the odoh_tlcp family's handlers instead.  The wiring hands
// it to servertlcp.Server.UseDOH.  Nil-safe: a nil service passes
// everything through.
func (s *Service) TLCPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s == nil || !s.routeFamily(w, r, s.tlcpFamily) {
			next.ServeHTTP(w, r)
		}
	})
}

// routeFamily is the media-type-dispatching shared by every family: the
// key-config and relay endpoints match by path, the target endpoint by
// media type — that path may be the DoH endpoint too, and RFC 9230 §4.1
// names the media type where the path cannot tell them apart.  The rides
// gate stays with the callers (Route checks the riding families; the TLCP
// middleware and the standalone handler dispatch unconditionally).
func (s *Service) routeFamily(w http.ResponseWriter, r *http.Request, f *family) bool {
	if f == nil {
		return false
	}
	switch r.URL.Path {
	case f.configsPath, f.relayPath:
		s.serve(w, r, f)
		return true
	case f.targetPath:
		if odoh.IsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
			s.serve(w, r, f)
			return true
		}
	}
	return false
}

// StandaloneHandler returns the handler for the standalone TLS listener
// (the TLS family without a DoH listener on its port).
func (s *Service) StandaloneHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serve(w, r, s.tlsFamily)
	})
}

// serveConfigs publishes the ObliviousDoHConfigs blob clients fetch for
// key discovery (RFC 9230 §5 — the discovery mechanism itself is out of
// scope there; routedns clients GET this exact path).
func (s *Service) serveConfigs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", config.MimeTypeODOHConfigs)
	w.Header().Set("Cache-Control", config.ODoHConfigsCacheControl)
	//nolint:gosec // G705: HPKE key-config wire format, not user-facing HTML
	_, _ = w.Write(s.configBlob())
}

// configBlob returns the published ObliviousDoHConfigs: the rotator's
// current blob when rotation is on, the static one otherwise.
func (s *Service) configBlob() []byte {
	if s.rotator != nil {
		return s.rotator.Configs()
	}
	return s.configs
}

// targetRing returns the decryptable key ring: the rotator's (current
// plus retired within overlap) when rotation is on, the static ring
// otherwise.  nil outside target/dual mode.
func (s *Service) targetRing() *odoh.KeyRing {
	if s.rotator != nil {
		return s.rotator.Ring()
	}
	return s.keys
}

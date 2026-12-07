// The three per-transport HTTP middlewares and the standalone handler: the
// only surfaces the transports and the wiring see.  Each middleware routes
// its family's oDoH requests — the relay and key-config endpoints by path,
// the target endpoint by media type (that path may be the DoH endpoint too;
// RFC 9230 §4.1 names the media type where the path cannot tell them
// apart) — and passes everything else through to the DoH handler.

package odoh

import (
	"net/http"
	"zjdns/config"
	"zjdns/internal/odoh"
)

// DOHMiddleware returns middleware that serves the TLS family on the DoH
// handler.  nil when the family is off or not routed via DoH (the wiring
// mounts StandaloneHandler instead).
func (s *Service) DOHMiddleware() func(http.Handler) http.Handler {
	if s == nil || s.dohFamily == nil || !s.dohFamily.viaDOH {
		return nil
	}
	return s.middleware(s.dohFamily)
}

// H3Middleware returns middleware that serves the QUIC family on the DoH3
// handler.  nil when the family is off.
func (s *Service) H3Middleware() func(http.Handler) http.Handler {
	if s == nil || s.h3Family == nil {
		return nil
	}
	return s.middleware(s.h3Family)
}

// TLCPMiddleware returns middleware that serves the TLCP family on the
// HTTP-over-TLCP handler.  nil when the family is off.
func (s *Service) TLCPMiddleware() func(http.Handler) http.Handler {
	if s == nil || s.tlcpFamily == nil {
		return nil
	}
	return s.middleware(s.tlcpFamily)
}

// middleware builds one family's routing middleware.
func (s *Service) middleware(f *familyState) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !s.routeFamily(w, r, f) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// StandaloneHandler returns the handler for the dedicated TLS listener that
// serves the TLS family when no DoH listener shares its port.  nil when the
// family is off or rides the DoH handler.
func (s *Service) StandaloneHandler() http.Handler {
	if s == nil || s.dohFamily == nil || s.dohFamily.viaDOH {
		return nil
	}
	f := s.dohFamily
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.dispatch(w, r, f)
	})
}

// routeFamily reports whether r was an oDoH request of family f and served
// it.  The media-type gate on the target path is what lets the oDoH
// endpoint and the DoH endpoint share one URL: a foreign-typed POST there
// passes through to the DoH handler (RFC 9230 §4.1 names the media type
// where the path cannot tell them apart).
func (s *Service) routeFamily(w http.ResponseWriter, r *http.Request, f *familyState) bool {
	if f == nil {
		return false
	}
	switch r.URL.Path {
	case f.configsPath, f.relayPath:
		s.dispatch(w, r, f)
		return true
	case f.targetPath:
		if odoh.IsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
			s.dispatch(w, r, f)
			return true
		}
	}
	return false
}

// dispatch routes r within family f's path space: the target query
// endpoint, the relay forwarding endpoint, and the well-known key config
// endpoint.  Path-claimed — a request to the target path with a foreign
// media type reaches serveTargetQuery's strict 415 (the standalone listener
// has no DoH handler to pass through to).
func (s *Service) dispatch(w http.ResponseWriter, r *http.Request, f *familyState) {
	switch r.URL.Path {
	case f.targetPath:
		// One decryptable-ring resolution per request (RFC 9230 §8: the
		// query opens under the current ring, retired keys inside the
		// overlap window included).
		ring := s.targetRing()
		if ring == nil {
			http.NotFound(w, r)
			return
		}
		s.serveTargetQuery(w, r, f, ring)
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

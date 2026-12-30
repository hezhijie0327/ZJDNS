// The per-family HTTP middlewares: the only surface the transports and the
// wiring see.  Each middleware routes its family's JSON API requests —
// Accept: application/dns-json on a GET without a dns parameter is the one
// signal, on the API path and the ridden listener's DoH path alike (the
// Cloudflare-style contract: the media type is always declared) — and
// passes everything else through to the DoH handler.

package jsonapi

import (
	"net/http"
	"strings"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
)

// middleware builds one family's routing middleware.
func (s *Service) middleware(f *familyState) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The wire GET carries a dns parameter — one raw-query scan, not
			// the url.Values map build, for a request this middleware passes
			// through.
			_, hasDNS := zdnsutil.RawQueryParam(r.URL.RawQuery, "dns")
			if r.Method != http.MethodGet || hasDNS {
				next.ServeHTTP(w, r)
				return
			}
			clientName, atPath := endpointClientName(r.URL.Path, f)
			if !atPath {
				next.ServeHTTP(w, r)
				return
			}
			// The JSON representation is selected by Accept on both
			// endpoints (RFC 9111 §4.1: the responses vary by it).
			w.Header().Set("Vary", "Accept")
			if !acceptsJSON(r.Header.Values("Accept")) {
				next.ServeHTTP(w, r)
				return
			}
			s.serve(w, r, f, clientName)
		})
	}
}

// endpointClientName matches path against family f's endpoints — the DoH
// path (always, on a rider mount) and the optional extra API path (the
// standalone site has only its API path) — and returns the client-name
// credential the path carried ("{endpoint}/{name}").
func endpointClientName(path string, f *familyState) (clientName string, ok bool) {
	for _, endpoint := range []string{f.path, f.dohPath} {
		if endpoint == "" {
			continue
		}
		if name, ok := zdnsutil.ClientNameFromPath(path, endpoint); ok {
			return name, true
		}
	}
	return "", false
}

// acceptsJSON reports whether any Accept media range names the JSON API's
// media type — parameters and case tolerated, wildcards not counted (the
// explicit Accept is the trigger; a browser's */* must not turn a DoH path
// into the JSON API).
func acceptsJSON(values []string) bool {
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(mediaType(part), config.MimeTypeDNSJSON) {
				return true
			}
		}
	}
	return false
}

// mediaType returns the "type/subtype" of one media range — parameters
// trimmed, case-insensitive per RFC 9110 §8.3.1.
func mediaType(rangeValue string) string {
	return strings.TrimSpace(strings.TrimSpace(strings.SplitN(rangeValue, ";", 2)[0]))
}

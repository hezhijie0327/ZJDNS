// The standalone site's handler: what the dedicated TLS listener
// ({ "proto": "json" }) serves — the API path (and "{path}/{name}") with
// Accept: application/dns-json on a GET, 404 for everything else (there is
// no DoH handler behind it to pass through to).

package jsonapi

import (
	"net/http"
	zdnsutil "zjdns/internal/dnsutil"
)

// StandaloneHandler returns the handler for the dedicated TLS listener.
// nil when no standalone entry is configured.
func (s *Service) StandaloneHandler() http.Handler {
	if s == nil || s.standalone == nil {
		return nil
	}
	f := s.standalone
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, hasDNS := zdnsutil.RawQueryParam(r.URL.RawQuery, "dns")
		if r.Method != http.MethodGet || hasDNS {
			http.NotFound(w, r)
			return
		}
		clientName, ok := zdnsutil.ClientNameFromPath(r.URL.Path, f.path)
		if !ok {
			http.NotFound(w, r)
			return
		}
		// Credential precedence, strongest first: the verified mTLS client
		// certificate (RFC 8446 §4.4.2 — armed by certificate.tls
		// client_ca_file, which the standalone listener inherits through
		// ETLSConfigForDOH), then the "{path}/{name}" path form.
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			leaf := r.TLS.PeerCertificates[0]
			if name := zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, s.domain); name != "" {
				clientName = name
			}
		}
		w.Header().Set("Vary", "Accept")
		if !acceptsJSON(r.Header.Values("Accept")) {
			http.NotFound(w, r)
			return
		}
		s.serve(w, r, f, clientName)
	})
}

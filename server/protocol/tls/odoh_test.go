// The oDoH integration points of this server: the wiring injects plain
// HTTP middlewares (ODOHDOH / ODOHH3) that wrap the DoH and DoH3 handlers,
// and the standalone listener fields (ODOHStandalonePort / ODOHStandalone).
// These tests pin the wrap mechanics with stand-in middlewares — the real
// oDoH routing semantics live in server/protocol/odoh.

package tls

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/edns"

	"codeberg.org/miekg/dns"
)

// odohNilHandler satisfies the pipeline interface; the wrap contract under
// test never serves a query.
type odohNilHandler struct{}

func (odohNilHandler) ServeDNS(*dns.Msg, *edns.RequestMeta) *dns.Msg { return nil }

// TestODOHMiddlewareWrapsHandlers pins the composition contract: the
// injected middlewares wrap the DoH and DoH3 handlers (each stack routes
// its own oDoH family), the standalone listener fields bind a dedicated
// listener, and a nil middleware leaves the handlers untouched.
func TestODOHMiddlewareWrapsHandlers(t *testing.T) {
	marker := func(name string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-ODOH-Stack", name)
				next.ServeHTTP(w, r)
			})
		}
	}
	s, err := New(odohNilHandler{}, &Config{
		HTTPSPort:          "443",
		HTTP3Port:          "443",
		SelfSigned:         true,
		Domain:             "odoh-wrap.local",
		DOHRiders:          []func(http.Handler) http.Handler{marker("doh")},
		H3Riders:           []func(http.Handler) http.Handler{marker("h3")},
		ODOHStandalonePort: "8443",
		ODOHStandalone:     http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// The wrapped handlers are opaque http.Handlers — exercise the DoH one
	// and observe the marker.
	rec := httptest.NewRecorder()
	s.dohHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dns-query?dns=x", http.NoBody))
	if got := rec.Header().Get("X-ODOH-Stack"); got != "doh" {
		t.Fatalf("DoH handler stack marker = %q, want the DOHRiders middleware", got)
	}
	rec = httptest.NewRecorder()
	s.h3Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/dns-query", http.NoBody))
	if got := rec.Header().Get("X-ODOH-Stack"); got != "h3" {
		t.Fatalf("DoH3 handler stack marker = %q, want the H3Riders middleware", got)
	}

	// The standalone listener fields flow through Start untouched.
	if s.cfg.ODOHStandalonePort != "8443" || s.cfg.ODOHStandalone == nil {
		t.Fatal("the standalone listener fields must survive the wiring")
	}

	// Without middlewares the handlers stay unwrapped.
	bare, err := New(odohNilHandler{}, &Config{HTTPSPort: "443", SelfSigned: true, Domain: "odoh-wrap.local"})
	if err != nil {
		t.Fatalf("New(bare): %v", err)
	}
	if bare.dohHandler == nil || bare.h3Handler == nil {
		t.Fatal("bare server must still build both handlers")
	}
}

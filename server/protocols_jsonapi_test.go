package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
)

// TestJSONAPIWiring pins the `json` rider's wiring: a mount on an
// HTTP-family listener enables that family with the listener's port and the
// rider's path, an unmounted family reports disabled, and the wrapped DoH
// handler serves both client forms through the real chain — a localhost
// question is answered by the Special layer, no upstream involved.
func TestJSONAPIWiring(t *testing.T) {
	cfg := &config.ServerConfig{
		Upstream: []config.UpstreamServer{{Protocol: config.ProtoRecursive}},
	}
	cfg.Server.Listeners = []config.ListenerConfig{
		{
			Proto: config.ProtoHTTPS, Port: "14443", Path: config.DefaultQueryPath,
			Riders: []config.RiderMount{{Name: config.RiderJSON}},
		},
		{
			Proto: config.ProtoHTTPTLCP, Port: "14444",
			Riders: []config.RiderMount{{Name: config.RiderJSON, Path: "json"}},
		},
		// The standalone site: its own listener, its own port, beside the
		// TLS-family rider mount (the two may serve together).
		{Proto: config.ProtoJSON, Port: "14445"},
	}
	cfg.Server.Certificate.Domain = "dns.example.com"
	cfg.Server.Certificate.TLS = config.TLSCertificate{SelfSigned: true}
	cfg.Server.Certificate.TLCP = config.TLCPCertificate{SelfSigned: true}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if st := srv.jsonapi.TLSStatus(); !st.Enabled || st.Port != "14443" || st.Path != "/resolve" {
		t.Errorf("TLSStatus = %+v, want port 14443 path /resolve", st)
	}
	if st := srv.jsonapi.TLCPStatus(); !st.Enabled || st.Port != "14444" || st.Path != "/json" {
		t.Errorf("TLCPStatus = %+v, want port 14444 path /json", st)
	}
	if st := srv.jsonapi.QUICStatus(); st.Enabled {
		t.Errorf("QUICStatus = %+v, want disabled", st)
	}
	if st := srv.jsonapi.StandaloneStatus(); !st.Enabled || st.Port != "14445" || st.Path != "/resolve" {
		t.Errorf("StandaloneStatus = %+v, want port 14445 path /resolve", st)
	}
	if srv.jsonStandalone == nil || srv.jsonStandalone.Name() != config.ProtoJSON {
		t.Fatalf("standalone listener = %v, want a %q-listener", srv.jsonStandalone, config.ProtoJSON)
	}

	// The Google path form: the API path with Accept: application/dns-json.
	rec := httptest.NewRecorder()
	apiReq := httptest.NewRequest(http.MethodGet, "/resolve?name=localhost&type=A", http.NoBody)
	apiReq.Header.Set("Accept", config.MimeTypeDNSJSON)
	srv.tls.DOHHandler().ServeHTTP(rec, apiReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != config.MimeTypeDNSJSON {
		t.Fatalf("API GET: status %d content-type %q body %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	var doc struct {
		Status   int `json:"Status"`
		Question []struct {
			Name string `json:"name"`
		} `json:"Question"`
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if doc.Status != 0 || len(doc.Question) != 1 || doc.Question[0].Name != "localhost." || len(doc.Answer) == 0 {
		t.Errorf("document = status %d question %+v answer %+v", doc.Status, doc.Question, doc.Answer)
	}

	// The Cloudflare form: the DoH path with Accept: application/dns-json.
	rec = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/dns-query?name=localhost&type=A", http.NoBody)
	r.Header.Set("Accept", config.MimeTypeDNSJSON)
	srv.tls.DOHHandler().ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != config.MimeTypeDNSJSON || rec.Header().Get("Vary") != "Accept" {
		t.Errorf("Cloudflare-form GET: status %d content-type %q vary %q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Vary"))
	}

	// Without the Accept media type neither endpoint answers JSON: the API
	// path passes through to the DoH handler (404 — it is not its endpoint),
	// the DoH path to its RFC 8484 handler (400: no dns parameter).
	rec = httptest.NewRecorder()
	srv.tls.DOHHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/resolve?name=localhost&type=A", http.NoBody))
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") == config.MimeTypeDNSJSON {
		t.Errorf("API GET without Accept: status %d content-type %q, want the DoH handler's 404", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = httptest.NewRecorder()
	srv.tls.DOHHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/dns-query?name=localhost", http.NoBody))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("wire GET without dns: status %d, want 400 from the DoH handler", rec.Code)
	}

	// Without a mount every family reports disabled.
	bare, err := New(&config.ServerConfig{Upstream: []config.UpstreamServer{{Protocol: config.ProtoRecursive}}})
	if err != nil {
		t.Fatalf("New(bare): %v", err)
	}
	if st := bare.jsonapi.TLSStatus(); st.Enabled {
		t.Errorf("unmounted TLSStatus = %+v, want disabled", st)
	}
	if st := bare.jsonapi.StandaloneStatus(); st.Enabled || bare.jsonStandalone != nil {
		t.Errorf("unmounted StandaloneStatus = %+v listener %v, want off", st, bare.jsonStandalone)
	}
}

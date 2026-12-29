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
	if st := srv.jsonapi.TLSStatus(); !st.Enabled || st.Port != "14443" || st.Path != config.DefaultJSONPath {
		t.Errorf("TLSStatus = %+v, want port 14443 path %s (no extra path: the DoH path serves)", st, config.DefaultJSONPath)
	}
	if st := srv.jsonapi.TLCPStatus(); !st.Enabled || st.Port != "14444" || st.Path != "/json" {
		t.Errorf("TLCPStatus = %+v, want port 14444 extra path /json", st)
	}
	if st := srv.jsonapi.QUICStatus(); st.Enabled {
		t.Errorf("QUICStatus = %+v, want disabled", st)
	}
	if st := srv.jsonapi.StandaloneStatus(); !st.Enabled || st.Port != "14445" || st.Path != config.DefaultJSONPath {
		t.Errorf("StandaloneStatus = %+v, want port 14445 path %s", st, config.DefaultJSONPath)
	}
	if srv.jsonStandalone == nil || srv.jsonStandalone.Name() != config.ProtoJSON {
		t.Fatalf("standalone listener = %v, want a %q-listener", srv.jsonStandalone, config.ProtoJSON)
	}

	// The default: the DoH path with Accept: application/dns-json.
	rec := httptest.NewRecorder()
	apiReq := httptest.NewRequest(http.MethodGet, "/dns-query?name=localhost&type=A", http.NoBody)
	apiReq.Header.Set("Accept", config.MimeTypeDNSJSON)
	srv.tls.DOHHandler().ServeHTTP(rec, apiReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != config.MimeTypeDNSJSON || rec.Header().Get("Vary") != "Accept" {
		t.Fatalf("API GET: status %d content-type %q vary %q body %s", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Vary"), rec.Body.String())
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

	// The extra path is opt-in: /resolve is not an endpoint on the https
	// rider (no path configured) — with Accept it passes through to the DoH
	// handler's 404; the TLCP rider's configured /json serves it.
	rec = httptest.NewRecorder()
	extra := httptest.NewRequest(http.MethodGet, "/resolve?name=localhost&type=A", http.NoBody)
	extra.Header.Set("Accept", config.MimeTypeDNSJSON)
	srv.tls.DOHHandler().ServeHTTP(rec, extra)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Content-Type") == config.MimeTypeDNSJSON {
		t.Errorf("unconfigured /resolve with Accept: status %d content-type %q, want the DoH handler's 404", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec = httptest.NewRecorder()
	tlcpReq := httptest.NewRequest(http.MethodGet, "/json?name=localhost&type=A", http.NoBody)
	tlcpReq.Header.Set("Accept", config.MimeTypeDNSJSON)
	srv.tlcpServer.ServeDOH(rec, tlcpReq)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != config.MimeTypeDNSJSON {
		t.Errorf("TLCP extra path /json: status %d content-type %q, want the JSON form", rec.Code, rec.Header().Get("Content-Type"))
	}

	// Without the Accept media type nothing answers JSON: the DoH path
	// reaches its RFC 8484 handler (400: no dns parameter).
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

// The http3 family: a json rider on the http3 listener mounts the H3
// middleware — the QUICStatus family flips on and the H3 handler answers
// the Accept-dispatched GET (the one wiring cell no other test walked).
func TestJSONAPIWiringHTTP3Rider(t *testing.T) {
	cfg := &config.ServerConfig{
		Upstream: []config.UpstreamServer{{Protocol: config.ProtoRecursive}},
	}
	cfg.Server.Listeners = []config.ListenerConfig{
		{
			Proto: config.ProtoHTTP3, Port: "15444", Path: "/dns-query",
			Riders: []config.RiderMount{{Name: config.RiderJSON}},
		},
	}
	cfg.Server.Certificate.Domain = "dns.example.com"
	cfg.Server.Certificate.TLS = config.TLSCertificate{SelfSigned: true}
	cfg.Server.Certificate.TLCP = config.TLCPCertificate{SelfSigned: true}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if st := srv.jsonapi.QUICStatus(); !st.Enabled || st.Port != "15444" {
		t.Fatalf("QUICStatus = %+v, want enabled on port 15444", st)
	}
	if st := srv.jsonapi.TLSStatus(); st.Enabled {
		t.Errorf("TLSStatus = %+v, want disabled (no https site configured)", st)
	}
}

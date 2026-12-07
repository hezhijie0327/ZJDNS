package tls

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
)

// dohWire is a packed query in the two DoH transfer forms: the bare wire for
// POST and its base64url for GET.
func dohWire(t *testing.T) (post []byte, get string) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	q.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	post = q.Data[dns.MsgPrefixSize:]
	return post, base64.RawURLEncoding.EncodeToString(post)
}

// TestServeDOHRoutesODOH pins the oDoH families riding the DoH listeners:
// when the odoh (TLS) family's port equals the DoH port, the DoH handler
// serves its oDoH endpoints — key config and relay by path, sealed POSTs on
// the shared query path by media type — and leaves every DoH request alone.
// The odoh3 family serves HTTP/3 requests on the DoH3 listener.
func TestServeDOHRoutesODOH(t *testing.T) {
	dohPOST, dohGET := dohWire(t)
	s, kp := newODoHTestServer(t)
	s.odohTLS.onDOH = true
	s.odohTLS.relayClient = s.newODoHRelayClient(s.odohTLS)

	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	// Sealed oDoH POST; h3 marks it as an HTTP/3 request.
	odohPOST := func(path string, h3 bool) (*http.Request, *odoh.QueryContext) {
		r, qctx := odohSealedRequest(t, nil, kp, path)
		if h3 {
			r.Proto = "HTTP/3.0"
		}
		return r, qctx
	}

	// The shared query path: the media type tells oDoH from DoH.
	r, qctx := odohPOST(config.DefaultODoHTargetPath, false)
	w := serve(r)
	if w.Code != http.StatusOK || !odoh.IsMediaType(w.Header().Get("Content-Type"), config.MimeTypeODOH) {
		t.Fatalf("oDoH on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}
	odohOpenRecorded(t, w, qctx)

	doHPOST := httptest.NewRequest(http.MethodPost, config.DefaultODoHTargetPath, bytes.NewReader(dohPOST))
	doHPOST.Header.Set("Content-Type", dnshttp.MimeType)
	w = serve(doHPOST)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != dnshttp.MimeType {
		t.Fatalf("DoH POST on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}
	w = serve(httptest.NewRequest(http.MethodGet, config.DefaultODoHTargetPath+"?dns="+dohGET, http.NoBody))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != dnshttp.MimeType {
		t.Fatalf("DoH GET on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}

	// The oDoH-only endpoints ride by path.
	w = serve(httptest.NewRequest(http.MethodGet, config.DefaultODoHConfigsPath, http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("key config on the DoH listener: status %d", w.Code)
	}
	if _, err := odoh.ParseConfigs(w.Body.Bytes()); err != nil {
		t.Fatalf("served configs: %v", err)
	}
	// The relay endpoint answers without reaching the network: a chain that
	// names this listener (the request Host) is a loop.
	relayReq := httptest.NewRequest(http.MethodPost, config.DefaultODoHRelayPath+"?targethost=example.com&targetpath=/", bytes.NewReader([]byte("x")))
	relayReq.Header.Set("Content-Type", config.MimeTypeODOH)
	w = serve(relayReq)
	if w.Code != http.StatusLoopDetected {
		t.Fatalf("relay endpoint on the DoH listener: status %d, want 508", w.Code)
	}

	// HTTP/3 rides only when the odoh3 family is configured.
	r, _ = odohPOST(config.DefaultODoHTargetPath, true)
	if w = serve(r); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("oDoH over HTTP/3 without the odoh3 family: status %d, want 415 from DoH", w.Code)
	}
	s.odohQUIC = &odohFamily{name: "odoh3", proto: config.ProtoODOH3, port: s.cfg.HTTP3Port, onDOH: true, mode: config.ODoHModeTarget, targetPath: config.DefaultODoHTargetPath, relayPath: config.DefaultODoHRelayPath, configsPath: config.DefaultODoHConfigsPath}
	r, qctx = odohPOST(config.DefaultODoHTargetPath, true)
	if w = serve(r); w.Code != http.StatusOK {
		t.Fatalf("oDoH over HTTP/3 on the DoH3 listener: status %d", w.Code)
	}
	odohOpenRecorded(t, w, qctx)

	// A distinct oDoH endpoint is oDoH's alone.
	s.odohTLS.targetPath = "/odoh"
	r, qctx = odohPOST("/odoh", false)
	if w = serve(r); w.Code != http.StatusOK {
		t.Fatalf("oDoH on its own endpoint: status %d", w.Code)
	}
	odohOpenRecorded(t, w, qctx)
	r, _ = odohPOST(config.DefaultODoHTargetPath, false)
	if w = serve(r); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("oDoH media type on the DoH endpoint: status %d, want 415 from DoH", w.Code)
	}

	// Without the ride nothing is routed: oDoH's paths belong to DoH.
	s.odohTLS.onDOH = false
	r, _ = odohPOST("/odoh", false)
	if w = serve(r); w.Code != http.StatusNotFound {
		t.Fatalf("oDoH endpoint on a plain DoH listener: status %d, want 404", w.Code)
	}
}

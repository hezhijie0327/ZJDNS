package tlcp

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	odohsvc "zjdns/server/protocol/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
)

// ipCaptureHandler records the client IP the pipeline entry received.
type ipCaptureHandler struct {
	got  net.IP
	name string
}

func (h *ipCaptureHandler) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	h.got = meta.ClientIP
	h.name = meta.ClientName
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

func TestServeDOHTrustedProxyClientIP(t *testing.T) {
	_, proxyNet, err := net.ParseCIDR("203.0.113.0/24") // TEST-NET-3 as the reverse proxy
	if err != nil {
		t.Fatal(err)
	}
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	wire := query.Data
	newRequest := func(remote, cfIP string) *http.Request {
		r := httptest.NewRequest(http.MethodGet,
			config.DefaultQueryPath+"?dns="+base64.RawURLEncoding.EncodeToString(wire[dns.MsgPrefixSize:]), http.NoBody)
		r.RemoteAddr = remote
		if cfIP != "" {
			r.Header.Set(zdnsutil.HeaderCFConnectingIP, cfIP)
		}
		return r
	}

	tests := []struct {
		name    string
		trusted []*net.IPNet
		remote  string
		cfIP    string
		want    string
	}{
		{
			name:    "trusted peer adopts CF-Connecting-IP",
			trusted: []*net.IPNet{proxyNet},
			remote:  "203.0.113.10:443",
			cfIP:    "192.0.2.7",
			want:    "192.0.2.7",
		},
		{
			name:    "untrusted peer ignores CF-Connecting-IP",
			trusted: []*net.IPNet{proxyNet},
			remote:  "198.51.100.20:443",
			cfIP:    "192.0.2.7",
			want:    "198.51.100.20",
		},
		{
			name:   "no trusted list keeps socket address",
			remote: "203.0.113.10:443",
			cfIP:   "192.0.2.7",
			want:   "203.0.113.10",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &ipCaptureHandler{}
			s := &Server{handler: h}
			s.SetTrustedProxies(tt.trusted)
			rec := httptest.NewRecorder()
			s.ServeDOH(rec, newRequest(tt.remote, tt.cfIP))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			if got := h.got.String(); got != tt.want {
				t.Errorf("client IP = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestServeDOHGETSizeGate pins the Round 6 audit P6 decode-free upper-bound
// gate on the HTTPTLCP copy of the DoH handler (mirrors tls/https.go): a
// GET dns parameter whose encoded length exceeds the wire limit's encoded
// form is rejected with 400 without decoding; a normal query still passes.
func TestServeDOHGETSizeGate(t *testing.T) {
	s := &Server{handler: &ipCaptureHandler{}}
	maxEncoded := base64.RawURLEncoding.EncodedLen(config.DefaultDOHMaxRequestSize)

	overWire := base64.RawURLEncoding.EncodeToString(make([]byte, config.DefaultDOHMaxRequestSize+1))
	if len(overWire) <= maxEncoded {
		t.Fatalf("test premise: encoded length %d must exceed maxEncoded %d", len(overWire), maxEncoded)
	}
	r := httptest.NewRequest(http.MethodGet, config.DefaultQueryPath+"?dns="+overWire, http.NoBody)
	r.RemoteAddr = "192.0.2.1:443"
	rec := httptest.NewRecorder()
	s.ServeDOH(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("over-limit GET status = %d, want 400", rec.Code)
	}

	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet,
		config.DefaultQueryPath+"?dns="+base64.RawURLEncoding.EncodeToString(query.Data[dns.MsgPrefixSize:]), http.NoBody)
	r.RemoteAddr = "192.0.2.1:443"
	rec = httptest.NewRecorder()
	s.ServeDOH(rec, r)
	if rec.Code != http.StatusOK {
		t.Errorf("normal GET status = %d, want 200", rec.Code)
	}
}

// TestODOHRoutesOnDOHTLCP pins the odoh_tlcp integration: New wraps the DoH
// handler with the injected oDoH service's TLCP middleware — applied to the
// shared-port entry (ServeDOH) and the standalone listener handler alike —
// while DoH requests still reach the DoH handler.  The oDoH probe uses the
// relay loop check (targethost naming the relay itself → 508) so no network
// is touched.
func TestODOHRoutesOnDOHTLCP(t *testing.T) {
	svc, err := odohsvc.New(nil, nil, &odohsvc.Config{
		TLCP: odohsvc.Family{Port: "443", Mode: config.ODoHModeRelay},
	})
	if err != nil {
		t.Fatalf("odoh.New: %v", err)
	}
	s := &Server{handler: &ipCaptureHandler{}}
	s.dohHTTP = wrapODOH(svc, http.HandlerFunc(s.serveDOH))

	proxy := func(h http.Handler) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, config.DefaultODoHRelayPath+"?targethost=relay.local&targetpath=/", http.NoBody)
		r.Header.Set("Content-Type", config.MimeTypeODOH)
		r.Host = "relay.local" // names this relay: the loop check fires before any dial
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := proxy(http.HandlerFunc(s.ServeDOH)); w.Code != http.StatusLoopDetected {
		t.Errorf("shared-port entry: status %d, want the oDoH middleware's 508", w.Code)
	}
	if w := proxy(s.dohHTTP); w.Code != http.StatusLoopDetected {
		t.Errorf("standalone listener handler: status %d, want the oDoH middleware's 508", w.Code)
	}

	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet,
		config.DefaultQueryPath+"?dns="+base64.RawURLEncoding.EncodeToString(query.Data[dns.MsgPrefixSize:]), http.NoBody)
	r.RemoteAddr = "192.0.2.1:443"
	for name, h := range map[string]http.Handler{"shared-port entry": http.HandlerFunc(s.ServeDOH), "standalone listener": s.dohHTTP} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != dnshttp.MimeType {
			t.Errorf("%s: DoH GET status %d content-type %q, want 200 dns-message", name, w.Code, w.Header().Get("Content-Type"))
		}
	}

	// Without the service the DoH handler stays unwrapped: the oDoH path is
	// a plain 404 from DoH.
	bare := &Server{handler: &ipCaptureHandler{}}
	pr := httptest.NewRequest(http.MethodPost, config.DefaultODoHRelayPath+"?targethost=relay.local&targetpath=/", http.NoBody)
	pr.Header.Set("Content-Type", config.MimeTypeODOH)
	w := httptest.NewRecorder()
	bare.dohHandler().ServeHTTP(w, pr)
	if w.Code != http.StatusNotFound {
		t.Errorf("bare server: oDoH path status %d, want 404 from DoH", w.Code)
	}
}

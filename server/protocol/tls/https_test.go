package tls

import (
	"bytes"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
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

// TestServeHTTPPostNotCacheable pins RFC 8484 §5.1: POST responses are not
// cacheable ("this is not widely implemented and is not advised for DoH"),
// so they carry no freshness lifetime — Cache-Control: no-store instead of
// the GET max-age — and GET keeps the §5.1 freshness lifetime.
func TestServeHTTPPostNotCacheable(t *testing.T) {
	h := &ipCaptureHandler{}
	s := &Server{cfg: &Config{}, handler: h}

	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	wire := query.Data[dns.MsgPrefixSize:]

	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, config.DefaultQueryPath, bytes.NewReader(wire))
	r.Header.Set("Content-Type", "application/dns-message")
	s.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status = %d, want %d", rec.Code, http.StatusOK)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("POST Cache-Control = %q, want no-store — a POST response must not advertise a freshness lifetime (RFC 8484 §5.1)", cc)
	}

	rec = httptest.NewRecorder()
	gr := httptest.NewRequest(http.MethodGet, config.DefaultQueryPath+"?dns="+base64.RawURLEncoding.EncodeToString(wire), http.NoBody)
	s.ServeHTTP(rec, gr)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", rec.Code, http.StatusOK)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.HasPrefix(cc, "max-age=") {
		t.Fatalf("GET Cache-Control = %q, want max-age=<minTTL> (RFC 8484 §5.1)", cc)
	}
}

func TestLeafNotAfterClampedToCA(t *testing.T) {
	now := time.Now()
	caNotAfter := now.Add(10 * 24 * time.Hour) // CA expires sooner than the leaf's default

	// Leaf validity longer than the CA's remaining life: clamped to the CA.
	if got := zdnsutil.LeafNotAfter(now, caNotAfter, config.DefaultServerCertValidity); !got.Equal(caNotAfter) {
		t.Errorf("leafNotAfter = %v, want clamped to CA %v", got, caNotAfter)
	}

	// Normal case: CA outlives the leaf — leaf keeps its own validity.
	caLong := now.Add(365 * 24 * time.Hour)
	want := now.Add(config.DefaultServerCertValidity)
	if got := zdnsutil.LeafNotAfter(now, caLong, config.DefaultServerCertValidity); !got.Equal(want) {
		t.Errorf("leafNotAfter = %v, want %v", got, want)
	}
}

func TestServeHTTPTrustedProxyClientIP(t *testing.T) {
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
			s := &Server{cfg: &Config{}, handler: h, trustedProxies: tt.trusted}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, newRequest(tt.remote, tt.cfIP))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
			}
			if got := h.got.String(); got != tt.want {
				t.Errorf("client IP = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestParseDOHRequestGETSizeGate pins the decode-free
// upper-bound gate: a GET dns parameter longer than the base64url encoded
// form of DefaultDOHMaxRequestSize is rejected with 400 without ever
// decoding (the old gate decoded every parameter just to measure it), a
// boundary-band parameter that decodes above the wire limit is still
// rejected, and a normal parameter passes the gate untouched.
func TestParseDOHRequestGETSizeGate(t *testing.T) {
	s := &Server{cfg: &Config{}, handler: &ipCaptureHandler{}}
	maxEncoded := base64.RawURLEncoding.EncodedLen(config.DefaultDOHMaxRequestSize)

	// Valid base64 one byte ABOVE the wire limit (65536 bytes → maxEncoded+2
	// chars): must be rejected, and the fast path never allocates a decode.
	overWire := base64.RawURLEncoding.EncodeToString(make([]byte, config.DefaultDOHMaxRequestSize+1))
	if len(overWire) <= maxEncoded {
		t.Fatalf("test premise: encoded length %d must exceed maxEncoded %d", len(overWire), maxEncoded)
	}
	r := httptest.NewRequest(http.MethodGet, config.DefaultQueryPath+"?dns="+overWire, http.NoBody)
	if msg, code := s.parseDOHRequest(r, httptest.NewRecorder()); msg != nil || code != http.StatusBadRequest {
		t.Errorf("over-limit GET: got (%v, %d), want (nil, 400)", msg, code)
	}

	// Garbage far above the bound: rejected at the gate regardless of
	// base64 validity.
	huge := config.DefaultQueryPath + "?dns=" + strings.Repeat("A", maxEncoded+1024)
	r = httptest.NewRequest(http.MethodGet, huge, http.NoBody)
	if msg, code := s.parseDOHRequest(r, httptest.NewRecorder()); msg != nil || code != http.StatusBadRequest {
		t.Errorf("huge GET: got (%v, %d), want (nil, 400)", msg, code)
	}

	// A normal query passes the gate and parses.
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet,
		config.DefaultQueryPath+"?dns="+base64.RawURLEncoding.EncodeToString(query.Data[dns.MsgPrefixSize:]), http.NoBody)
	msg, code := s.parseDOHRequest(r, httptest.NewRecorder())
	if msg == nil || code != http.StatusOK {
		t.Errorf("normal GET: got (%v, %d), want (msg, 200)", msg, code)
	}
}

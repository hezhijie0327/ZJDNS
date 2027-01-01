package jsonapi

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
	rd "codeberg.org/miekg/dns/rdata"
)

// stubHandler is the pipeline stub: it records the request and the request
// metadata, and answers from its builder.
type stubHandler struct {
	req   *dns.Msg
	meta  *edns.RequestMeta
	build func(req *dns.Msg) *dns.Msg
}

// nextRecorder stands in for the DoH handler: it records that the
// middleware passed a request through.
type nextRecorder struct{ hits int }

func (n *nextRecorder) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	n.hits++
	w.WriteHeader(http.StatusTeapot)
}

func (h *stubHandler) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	h.req, h.meta = req, meta
	return h.build(req)
}

// answer builds a NOERROR reply: the question echoed, RA set, one A record.
func answer(req *dns.Msg) *dns.Msg {
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	return resp
}

// newTestService builds a Service with a DoH-family mount at /resolve on a
// listener whose DoH path is /dns-query.
func newTestService(t *testing.T, h *stubHandler) (*Service, *familyState, *nextRecorder) {
	t.Helper()
	s := New(h, nil, &Config{
		Domain: "dns.example.com",
		TLS:    Family{Port: "443", Path: "/resolve", DOHPath: config.DefaultQueryPath},
	})
	f := s.families[config.ProtoHTTPS]
	if f == nil {
		t.Fatal("DoH family not mounted")
	}
	return s, f, &nextRecorder{}
}

// serve routes one request through the family middleware.
func serve(t *testing.T, s *Service, f *familyState, next http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	s.middleware(f)(next).ServeHTTP(rec, r)
	return rec
}

// jsonReq builds a GET carrying Accept: application/dns-json — the one
// signal that selects the JSON representation, on the API path and the DoH
// path alike.
func jsonReq(target string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, http.NoBody)
	r.Header.Set("Accept", config.MimeTypeDNSJSON)
	return r
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return doc
}

// TestServeJSONAPIQuery pins the happy path: a GET on the API path builds
// one IN question with RD set, resolves it through the handler with the
// family's request metadata, and renders Google's document under the JSON
// media type — numeric types, CORS, RFC 8484 §5.1 freshness.
func TestServeJSONAPIQuery(t *testing.T) {
	h := &stubHandler{build: answer}
	s, f, next := newTestService(t, h)
	r := jsonReq("/resolve?name=example.com&type=A")
	rec := serve(t, s, f, next, r)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != config.MimeTypeDNSJSON {
		t.Errorf("Content-Type = %q, want %q", got, config.MimeTypeDNSJSON)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "max-age=300" {
		t.Errorf("Cache-Control = %q, want max-age=300", got)
	}
	if next.hits != 0 {
		t.Errorf("DoH handler reached %d time(s), want 0", next.hits)
	}
	want := map[string]any{
		"Status": float64(0), "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
		"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
		"Answer": []any{map[string]any{
			"name": "example.com.", "type": float64(1), "TTL": float64(300), "data": "192.0.2.1",
		}},
	}
	if got := decode(t, rec); !reflect.DeepEqual(got, want) {
		t.Errorf("document =\n%v\nwant\n%v", got, want)
	}

	// The built query and the request metadata.
	req := h.req
	if !req.RecursionDesired || req.CheckingDisabled || req.Security || !req.AuthenticatedData || req.UDPSize != pool.UDPBufferSize {
		t.Errorf("query flags: rd=%t cd=%t do=%t ad=%t udpsize=%d", req.RecursionDesired, req.CheckingDisabled, req.Security, req.AuthenticatedData, req.UDPSize)
	}
	if z, qt := dnsutil.Question(req); z != "example.com." || qt != dns.TypeA {
		t.Errorf("question = %s/%d, want example.com./1", z, qt)
	}
	if h.meta == nil || h.meta.Protocol != config.ProtoJSON || !h.meta.IsSecure || h.meta.ClientName != "" {
		t.Errorf("meta = %+v", h.meta)
	}
	if h.meta == nil || h.meta.ClientIP.String() != "192.0.2.1" {
		t.Errorf("client ip = %v, want 192.0.2.1 (the socket address, no trusted proxies)", h.meta.ClientIP)
	}
}

// TestServeJSONAPIParameters pins the GET parameter set: Google's name /
// type / cd / do / ct / edns_client_subnet / random_padding, with
// Cloudflare's flag vocabulary (empty, 0, false, 1, true) and the
// {"error": ...} 400 body.  A rejected request never reaches the handler.
func TestServeJSONAPIParameters(t *testing.T) {
	tests := []struct {
		name    string
		query   string
		wantErr string // substring of the 400 body; "" = accepted
		check   func(t *testing.T, h *stubHandler, rec *httptest.ResponseRecorder)
	}{
		{"type defaults to A", "name=example.com", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if _, qt := dnsutil.Question(h.req); qt != dns.TypeA {
				t.Errorf("qtype = %d, want A", qt)
			}
		}},
		{"mnemonic type is case-insensitive", "name=example.com&type=aaaa", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if _, qt := dnsutil.Question(h.req); qt != dns.TypeAAAA {
				t.Errorf("qtype = %d, want AAAA", qt)
			}
		}},
		{"numeric type", "name=example.com&type=28", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if _, qt := dnsutil.Question(h.req); qt != dns.TypeAAAA {
				t.Errorf("qtype = %d, want AAAA", qt)
			}
		}},
		{"unknown numeric type rides an RFC 3597 question", "name=example.com&type=65534", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if _, qt := dnsutil.Question(h.req); qt != 65534 {
				t.Errorf("qtype = %d, want 65534", qt)
			}
			if _, ok := h.req.Question[0].(*dns.RFC3597); !ok {
				t.Errorf("question RR = %T, want *dns.RFC3597", h.req.Question[0])
			}
		}},
		{"cd and do set the header bits", "name=example.com&cd=1&do=true", "", func(t *testing.T, h *stubHandler, rec *httptest.ResponseRecorder) {
			if !h.req.CheckingDisabled || !h.req.Security {
				t.Errorf("cd=%t do=%t, want both set", h.req.CheckingDisabled, h.req.Security)
			}
			if doc := decode(t, rec); doc["CD"] != true {
				t.Errorf("CD = %v, want true", doc["CD"])
			}
		}},
		{"bad cd", "name=example.com&cd=2", "CD flag", nil},
		{"bad do", "name=example.com&do=maybe", "DO flag", nil},
		{"missing name", "type=A", `missing "name" parameter`, nil},
		{"bad name", "name=example..com", "invalid name", nil},
		{"empty label", "name=.example.com", "invalid name", nil},
		{"zero type", "name=example.com&type=0", "invalid type", nil},
		{"unknown type name", "name=example.com&type=NOPE", "invalid type", nil},
		{"out-of-range type", "name=example.com&type=65536", "invalid type", nil},
		{"ecs", "name=example.com&edns_client_subnet=1.2.3.4/24", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			sn := h.req.Pseudo[0].(*dns.SUBNET)
			if sn.Family != dnsutil.IPv4Family || sn.Netmask != 24 || sn.Scope != 0 || sn.Address.String() != "1.2.3.0" {
				t.Errorf("ecs = %+v, want 1.2.3.0/24 family 1 scope 0", sn)
			}
		}},
		{"ecs privacy form", "name=example.com&edns_client_subnet=0.0.0.0/0", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if sn := h.req.Pseudo[0].(*dns.SUBNET); sn.Netmask != 0 {
				t.Errorf("ecs netmask = %d, want 0", sn.Netmask)
			}
		}},
		{"ecs v6", "name=example.com&edns_client_subnet=2001:700:300::/48", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if sn := h.req.Pseudo[0].(*dns.SUBNET); sn.Family != dnsutil.IPv6Family || sn.Netmask != 48 {
				t.Errorf("ecs = %+v, want family 2 /48", sn)
			}
		}},
		// A bare address is the host route — dns.google accepts it live
		// (2026-12 interop), so the API must too.
		{"ecs bare ipv4 host route", "name=example.com&edns_client_subnet=1.2.3.4", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			sn := h.req.Pseudo[0].(*dns.SUBNET)
			if sn.Netmask != 32 || sn.Address.String() != "1.2.3.4" {
				t.Errorf("SUBNET = %s/%d, want 1.2.3.4/32", sn.Address, sn.Netmask)
			}
		}},
		{"ecs bare ipv6 host route", "name=example.com&edns_client_subnet=2001:db8::1", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			sn := h.req.Pseudo[0].(*dns.SUBNET)
			if sn.Family != dnsutil.IPv6Family || sn.Netmask != 128 {
				t.Errorf("SUBNET = %+v, want family 2 /128", sn)
			}
		}},
		{"ecs not an address", "name=example.com&edns_client_subnet=example.com/24", "edns_client_subnet", nil},
		// Zoned addresses name no network — both spellings are 400s.  The
		// v4-mapped form is the discriminating case: Unmap silently strips
		// its zone, so the check must run BEFORE the unmap.
		{"ecs v4-mapped with zone", "name=example.com&edns_client_subnet=::ffff:1.2.3.4%25eth0", "edns_client_subnet", nil},
		{"ecs plain v6 with zone", "name=example.com&edns_client_subnet=fe80::1%25eth0", "edns_client_subnet", nil},
		{"no ecs, no pseudo section", "name=example.com", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if len(h.req.Pseudo) != 0 {
				t.Errorf("pseudo = %v, want none", h.req.Pseudo)
			}
		}},
		{"first duplicate value wins", "name=first.example&name=second.example", "", func(t *testing.T, h *stubHandler, _ *httptest.ResponseRecorder) {
			if z, _ := dnsutil.Question(h.req); z != "first.example." {
				t.Errorf("qname = %s, want first.example.", z)
			}
		}},
		{"random_padding ignored", "name=example.com&random_padding=XmkMw~o_mgP2pf.gpw-Oi5dK", "", nil},
		{"ct javascript is json", "name=example.com&ct=application/x-javascript", "", func(t *testing.T, _ *stubHandler, rec *httptest.ResponseRecorder) {
			if got := rec.Header().Get("Content-Type"); got != config.MimeTypeDNSJSON {
				t.Errorf("Content-Type = %q, want JSON", got)
			}
		}},
		{"ct unknown is json", "name=example.com&ct=text/plain", "", func(t *testing.T, _ *stubHandler, rec *httptest.ResponseRecorder) {
			if got := rec.Header().Get("Content-Type"); got != config.MimeTypeDNSJSON {
				t.Errorf("Content-Type = %q, want JSON", got)
			}
		}},
		{"ct dns-message is the wire format", "name=example.com&ct=application/dns-message", "", func(t *testing.T, _ *stubHandler, rec *httptest.ResponseRecorder) {
			if got := rec.Header().Get("Content-Type"); got != dnshttp.MimeType {
				t.Errorf("Content-Type = %q, want %q", got, dnshttp.MimeType)
			}
			body := rec.Body.Bytes()
			m := new(dns.Msg)
			m.Data = binary.BigEndian.AppendUint16(nil, uint16(len(body))) //nolint:gosec // G115: a DNS message is uint16-bounded
			m.Data = append(m.Data, body...)
			if err := m.Unpack(); err != nil {
				t.Fatalf("unpack wire body: %v", err)
			}
			if !m.Response || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
				t.Errorf("wire reply: response=%t rcode=%d answers=%d", m.Response, m.Rcode, len(m.Answer))
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &stubHandler{build: answer}
			s, f, next := newTestService(t, h)
			rec := serve(t, s, f, next, jsonReq("/resolve?"+tc.query))
			if tc.wantErr != "" {
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
				}
				var body struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !strings.Contains(body.Error, tc.wantErr) {
					t.Errorf("error body = %q (%v), want it to contain %q", rec.Body.String(), err, tc.wantErr)
				}
				if got := rec.Header().Get("Content-Type"); got != config.MimeTypeDNSJSON {
					t.Errorf("Content-Type = %q, want %q", got, config.MimeTypeDNSJSON)
				}
				if h.req != nil {
					t.Errorf("handler reached for a rejected request")
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if tc.check != nil {
				tc.check(t, h, rec)
			}
		})
	}
}

// TestDispatch pins the routing rules: Accept: application/dns-json on a
// GET without a dns parameter is the one signal — on the API path (and
// "{path}/{name}") and on the ridden DoH path (and "{dohPath}/{name}")
// alike.  A request without it, a POST, an RFC 8484 wire GET and every
// other path pass through; a GET at either endpoint carries Vary: Accept.
func TestDispatch(t *testing.T) {
	jsonAccept := map[string]string{"Accept": "application/dns-json"}
	tests := []struct {
		name       string
		method     string
		target     string
		headers    map[string]string
		wantNext   bool
		wantStatus int
		wantVary   bool
		wantName   string
	}{
		{"API path with Accept json", http.MethodGet, "/resolve?name=example.com", jsonAccept, false, http.StatusOK, true, ""},
		{"API path without Accept passes through", http.MethodGet, "/resolve?name=example.com", nil, true, http.StatusTeapot, true, ""},
		{"POST on the API path passes through", http.MethodPost, "/resolve?name=example.com", jsonAccept, true, http.StatusTeapot, false, ""},
		{"API path with a client name", http.MethodGet, "/resolve/alice?name=example.com", jsonAccept, false, http.StatusOK, true, "alice"},
		{"API path with an invalid client name segment is not ours", http.MethodGet, "/resolve/Bad_Name?name=example.com", jsonAccept, true, http.StatusTeapot, false, ""},
		{"Cloudflare form on the DoH path", http.MethodGet, "/dns-query?name=example.com", jsonAccept, false, http.StatusOK, true, ""},
		{"Cloudflare form with parameters and case", http.MethodGet, "/dns-query?name=example.com", map[string]string{"Accept": "text/html, Application/DNS-JSON ;q=0.9"}, false, http.StatusOK, true, ""},
		{"Cloudflare form with a client name", http.MethodGet, "/dns-query/bob?name=example.com", jsonAccept, false, http.StatusOK, true, "bob"},
		{"DoH path without Accept passes through with Vary", http.MethodGet, "/dns-query?name=example.com", nil, true, http.StatusTeapot, true, ""},
		{"wire GET with Accept json passes through", http.MethodGet, "/dns-query?dns=AAAA&name=example.com", jsonAccept, true, http.StatusTeapot, false, ""},
		{"POST with Accept json passes through", http.MethodPost, "/dns-query?name=example.com", jsonAccept, true, http.StatusTeapot, false, ""},
		{"wildcard Accept is not the signal", http.MethodGet, "/dns-query?name=example.com", map[string]string{"Accept": "*/*"}, true, http.StatusTeapot, true, ""},
		{"other path with Accept json passes through", http.MethodGet, "/other?name=example.com", jsonAccept, true, http.StatusTeapot, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &stubHandler{build: answer}
			s, f, next := newTestService(t, h)
			r := httptest.NewRequest(tc.method, tc.target, http.NoBody)
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			rec := serve(t, s, f, next, r)
			if (next.hits != 0) != tc.wantNext {
				t.Fatalf("pass-through = %t, want %t (status %d body %s)", next.hits != 0, tc.wantNext, rec.Code, rec.Body.String())
			}
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := rec.Header().Get("Vary") == "Accept"; got != tc.wantVary {
				t.Errorf("Vary: Accept = %t, want %t", got, tc.wantVary)
			}
			if !tc.wantNext && h.meta != nil && h.meta.ClientName != tc.wantName {
				t.Errorf("client name = %q, want %q", h.meta.ClientName, tc.wantName)
			}
		})
	}
}

// TestServeJSONAPIADWithoutDO pins the AD contract: the document reports the
// validation result without do=1 — the built query carries the RFC 6840
// §5.7 AD-understanding bit (the JSON schema always has an AD field, Google
// and Cloudflare report it unconditionally) while DO (DNSSEC records) stays
// opt-in via do=1.
func TestServeJSONAPIADWithoutDO(t *testing.T) {
	h := &stubHandler{build: func(req *dns.Msg) *dns.Msg {
		resp := answer(req)
		resp.AuthenticatedData = true
		return resp
	}}
	s, f, next := newTestService(t, h)
	rec := serve(t, s, f, next, jsonReq("/resolve?name=example.com"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if h.req.Security {
		t.Error("DO set without do=1")
	}
	if doc := decode(t, rec); doc["AD"] != true {
		t.Errorf("AD = %v, want true (validation reported without do=1)", doc["AD"])
	}
}

// TestServeJSONAPISNIName pins the SNI client-name credential: "{name}.
// {domain}" on the request's TLS state names the client when the path form
// carried none; the bare domain or a foreign SNI does not.
func TestServeJSONAPISNIName(t *testing.T) {
	for _, tc := range []struct {
		sni, want string
	}{
		{"carol.dns.example.com", "carol"},
		{"dns.example.com", ""},
		{"carol.other.example", ""},
		{"", ""},
	} {
		h := &stubHandler{build: answer}
		s, f, next := newTestService(t, h)
		r := jsonReq("/resolve?name=example.com")
		r.TLS = &tls.ConnectionState{ServerName: tc.sni}
		if rec := serve(t, s, f, next, r); rec.Code != http.StatusOK {
			t.Fatalf("sni %q: status = %d", tc.sni, rec.Code)
		}
		if h.meta == nil || h.meta.ClientName != tc.want {
			t.Errorf("sni %q: client name = %q, want %q", tc.sni, h.meta.ClientName, tc.want)
		}
	}
}

// TestDocument pins the document beyond the happy path: a negative answer
// carries the SOA under Authority with no Answer and the negative freshness
// lifetime; the EDE options become Comment; a scoped ECS echo becomes
// edns_client_subnet and turns the response private; TXT keeps its quotes
// and an RFC 3597 generic renders its presentation form; a pre-packed cache
// hit (sections unparsed) is rendered from its wire with the AD gate kept;
// a DNS failure stays inside a 200 body.
func TestDocument(t *testing.T) {
	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.",
		Serial: 1, Refresh: 7200, Retry: 3600, Expire: 1209600, Minttl: 60,
	}
	txt := &dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{"v=spf1 -all"}}
	generic := &dns.RFC3597{
		Hdr:     dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		RFC3597: rd.RFC3597{RRType: 65534, Data: "c0000201"},
	}
	tests := []struct {
		name       string
		build      func(req *dns.Msg) *dns.Msg
		wantStatus int
		wantDoc    map[string]any
		wantCache  string
	}{
		{"negative answer", func(req *dns.Msg) *dns.Msg {
			resp := new(dns.Msg)
			zdnsutil.SetReply(resp, req)
			resp.RecursionAvailable = true
			resp.Rcode = dns.RcodeNameError
			resp.Ns = []dns.RR{soa}
			return resp
		}, http.StatusOK, map[string]any{
			"Status": float64(3), "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
			"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
			"Authority": []any{map[string]any{
				"name": "example.com.", "type": float64(6), "TTL": float64(600),
				"data": "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 60",
			}},
		}, "max-age=60"},
		{"ede comment and response scope", func(req *dns.Msg) *dns.Msg {
			resp := answer(req)
			resp.Pseudo = []dns.RR{
				&dns.EDE{InfoCode: dns.ExtendedErrorDNSBogus, ExtraText: "signature expired"},
				&dns.SUBNET{Family: dnsutil.IPv4Family, Netmask: 24, Scope: 24, Address: netip.MustParseAddr("198.51.100.0")},
			}
			return resp
		}, http.StatusOK, map[string]any{
			"Status": float64(0), "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
			"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
			"Answer": []any{map[string]any{
				"name": "example.com.", "type": float64(1), "TTL": float64(300), "data": "192.0.2.1",
			}},
			"Comment": "DNSSEC Bogus: signature expired",
			// RFC 7871 §7.3: the echo renders only for a query that carried
			// the option — this query sends none; the Cache-Control stays
			// private (the response's scope drives it).
		}, "private, max-age=300"},
		{"ede comment registry-desc fallback", func(req *dns.Msg) *dns.Msg {
			resp := answer(req)
			resp.Pseudo = []dns.RR{
				&dns.EDE{InfoCode: dns.ExtendedErrorStaleAnswer},
				&dns.EDE{InfoCode: edns.EDEZJDNSFallback},
			}
			return resp
		}, http.StatusOK, map[string]any{
			"Status": float64(0), "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
			"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
			"Answer": []any{map[string]any{
				"name": "example.com.", "type": float64(1), "TTL": float64(300), "data": "192.0.2.1",
			}},
			// Empty ExtraText falls back to the internal/ede registry
			// description; the private-use mark carries no fork name, so it
			// renders as "EDE 65280" with the registry text.
			"Comment": "Stale Answer: expired cache entry served stale while the refresh runs; " +
				"EDE 65280: response served from a fallback upstream — cascaded instances must not cache (private use)",
		}, "max-age=300"},
		{"txt quotes and generic rdata", func(req *dns.Msg) *dns.Msg {
			resp := answer(req)
			resp.RecursionAvailable = true
			resp.Answer = []dns.RR{txt, generic}
			return resp
		}, http.StatusOK, map[string]any{
			"Status": float64(0), "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
			"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
			"Answer": []any{
				map[string]any{"name": "example.com.", "type": float64(16), "TTL": float64(300), "data": `"v=spf1 -all"`},
				map[string]any{"name": "example.com.", "type": float64(65534), "TTL": float64(300), "data": `\# 4 c0000201`},
			},
		}, "max-age=300"},
		{"servfail stays in a 200 body", func(req *dns.Msg) *dns.Msg {
			resp := new(dns.Msg)
			zdnsutil.SetReply(resp, req)
			resp.Rcode = dns.RcodeServerFailure
			return resp
		}, http.StatusOK, map[string]any{
			"Status": float64(2), "TC": false, "RD": true, "RA": false, "AD": false, "CD": false,
			"Question": []any{map[string]any{"name": "example.com.", "type": float64(1)}},
		}, "max-age=0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &stubHandler{build: tc.build}
			s, f, next := newTestService(t, h)
			rec := serve(t, s, f, next, jsonReq("/resolve?name=example.com"))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if got := decode(t, rec); !reflect.DeepEqual(got, tc.wantDoc) {
				t.Errorf("document =\n%v\nwant\n%v", got, tc.wantDoc)
			}
			if got := rec.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Errorf("Cache-Control = %q, want %q", got, tc.wantCache)
			}
		})
	}
}

// TestDocumentPrePacked pins the cache-hit shape: a response served as its
// stored wire (Data set, sections and question unparsed) is unpacked for
// rendering, and the AD bit synced onto the message by the pre-packed
// builder survives the unpack.
func TestDocumentPrePacked(t *testing.T) {
	req := new(dns.Msg)
	zdnsutil.SetQuestionAny(req, "example.com.", dns.TypeA)
	full := answer(req)
	full.AuthenticatedData = true
	if err := full.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	// handler.BuildPrePackedResponse's shape: Data, Response, RA and the
	// synced Rcode/AD — nothing else.
	pre := &dns.Msg{
		Data:               full.Data,
		Response:           true,
		RecursionAvailable: true,
		AuthenticatedData:  full.AuthenticatedData,
		Rcode:              dns.RcodeSuccess,
	}
	doc, err := document(pre, &jsonQuery{name: "example.com.", qtype: dns.TypeA})
	if err != nil {
		t.Fatalf("document: %v", err)
	}
	if !doc.AD || !doc.RA || doc.Status != 0 || doc.TC {
		t.Errorf("header = status %d tc=%t ra=%t ad=%t", doc.Status, doc.TC, doc.RA, doc.AD)
	}
	if len(doc.Question) != 1 || doc.Question[0].Name != "example.com." || doc.Question[0].Type != dns.TypeA {
		t.Errorf("question = %+v", doc.Question)
	}
	if len(doc.Answer) != 1 || doc.Answer[0].Data != "192.0.2.1" || doc.Answer[0].TTL != 300 {
		t.Errorf("answer = %+v", doc.Answer)
	}
}

// TestServeJSONAPIHandlerFailure pins the 500 path: a nil or identity
// response from the chain is an API-level error, never a 200 with an empty
// document.
func TestServeJSONAPIHandlerFailure(t *testing.T) {
	for name, build := range map[string]func(req *dns.Msg) *dns.Msg{
		"nil":      func(*dns.Msg) *dns.Msg { return nil },
		"identity": func(req *dns.Msg) *dns.Msg { return req },
	} {
		h := &stubHandler{build: build}
		s, f, next := newTestService(t, h)
		rec := serve(t, s, f, next, jsonReq("/resolve?name=example.com"))
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: status = %d, want 500", name, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%s: body = %s, want an error document", name, rec.Body.String())
		}
	}
}

// TestRiderMount pins the rider seam: every mounted family yields its
// middleware, an unmounted family or a non-HTTP family is an error, and the
// status accessors report the mounts (and stay nil-safe).
func TestRiderMount(t *testing.T) {
	s := New(&stubHandler{build: answer}, nil, &Config{
		TLS:  Family{Port: "443", Path: "resolve", DOHPath: "dns-query"},
		TLCP: Family{Port: "8443", DOHPath: "dns-query"},
	})
	r := s.AsRider()
	for _, family := range []string{config.ProtoHTTPS, config.ProtoHTTPTLCP} {
		if _, err := r.Mount(family, &config.RiderMount{Name: config.RiderJSON}); err != nil {
			t.Errorf("Mount(%s): %v", family, err)
		}
	}
	for _, family := range []string{config.ProtoHTTP3, config.ProtoUDP} {
		if _, err := r.Mount(family, &config.RiderMount{Name: config.RiderJSON}); err == nil {
			t.Errorf("Mount(%s) = nil error, want an error", family)
		}
	}
	if st := s.TLSStatus(); !st.Enabled || st.Port != "443" || st.Path != "/resolve" {
		t.Errorf("TLSStatus = %+v, want port 443 path /resolve (extra path, slash applied)", st)
	}
	if st := s.TLCPStatus(); !st.Enabled || st.Port != "8443" || st.Path != "/dns-query" {
		t.Errorf("TLCPStatus = %+v, want the DoH path as the served path when no extra path is set", st)
	}
	// A rider with no extra path serves on the DoH path alone: /dns-query
	// answers the JSON form with Accept, /resolve is not an endpoint.
	h := &stubHandler{build: answer}
	bare := New(h, nil, &Config{Domain: "dns.example.com", TLS: Family{Port: "443", DOHPath: config.DefaultQueryPath}})
	if st := bare.TLSStatus(); !st.Enabled || st.Path != "/dns-query" || config.DefaultJSONPath != "/dns-query" {
		t.Errorf("bare TLSStatus = %+v (DefaultJSONPath %q), want the default /dns-query path", st, config.DefaultJSONPath)
	}
	next := &nextRecorder{}
	if rec := serve(t, bare, bare.families[config.ProtoHTTPS], next, jsonReq("/dns-query?name=example.com")); rec.Code != http.StatusOK || next.hits != 0 {
		t.Errorf("DoH path with Accept: status %d, pass-through %d; want the JSON form served", rec.Code, next.hits)
	}
	if rec := serve(t, bare, bare.families[config.ProtoHTTPS], next, jsonReq("/resolve?name=example.com")); next.hits != 1 {
		t.Errorf("/resolve with Accept and no configured path: pass-through %d (status %d), want it passed through", next.hits, rec.Code)
	}
	if st := s.QUICStatus(); st.Enabled {
		t.Errorf("QUICStatus = %+v, want disabled", st)
	}
	var none *Service
	if st := none.TLSStatus(); st.Enabled {
		t.Errorf("nil service TLSStatus = %+v, want disabled", st)
	}
	if f := s.families[config.ProtoHTTPS]; f.dohPath != "/dns-query" {
		t.Errorf("dohPath = %q, want /dns-query (slash applied)", f.dohPath)
	}
}

// TestStandaloneHandler pins the dedicated listener's handler: the API path
// and "{path}/{name}" are served (the SNI credential read off r.TLS),
// everything else — a wrong method included — is 404: the standalone site
// has no DoH handler to fall through to and the JSON API dispatch only
// knows GET.  Without a standalone entry the handler is nil.
func TestStandaloneHandler(t *testing.T) {
	h := &stubHandler{build: answer}
	s := New(h, nil, &Config{
		Domain:     "dns.example.com",
		Standalone: Family{Port: "8443", Path: "api"},
	})
	hh := s.StandaloneHandler()
	if hh == nil {
		t.Fatal("StandaloneHandler = nil, want a handler")
	}
	if st := s.StandaloneStatus(); !st.Enabled || st.Port != "8443" || st.Path != "/api" {
		t.Errorf("StandaloneStatus = %+v, want port 8443 path /api", st)
	}
	serveStandalone := func(r *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		hh.ServeHTTP(rec, r)
		return rec
	}
	r := jsonReq("/api?name=example.com")
	r.TLS = &tls.ConnectionState{ServerName: "dave.dns.example.com"}
	if rec := serveStandalone(r); rec.Code != http.StatusOK || h.meta == nil || h.meta.ClientName != "dave" || h.meta.Protocol != config.ProtoJSON {
		t.Errorf("API GET: status %d meta %+v, want 200 and the SNI client name dave under label json", rec.Code, h.meta)
	}
	if rec := serveStandalone(jsonReq("/api/erin?name=example.com")); rec.Code != http.StatusOK || h.meta == nil || h.meta.ClientName != "erin" {
		t.Errorf("named API GET: status %d client %q, want 200 and erin", rec.Code, h.meta.ClientName)
	}
	// The media type is required on the standalone listener too; a non-GET
	// is not the API's.
	if rec := serveStandalone(httptest.NewRequest(http.MethodGet, "/api?name=example.com", http.NoBody)); rec.Code != http.StatusNotFound {
		t.Errorf("API GET without Accept: status %d, want 404", rec.Code)
	}
	if rec := serveStandalone(httptest.NewRequest(http.MethodPost, "/api?name=example.com", http.NoBody)); rec.Code != http.StatusNotFound {
		t.Errorf("POST: status %d, want 404", rec.Code)
	}
	for _, target := range []string{"/resolve?name=example.com", "/dns-query?name=example.com", "/"} {
		if rec := serveStandalone(jsonReq(target)); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s with Accept json: status %d, want 404 (only the API path exists on the standalone site)", target, rec.Code)
		}
	}
	if New(h, nil, &Config{}).StandaloneHandler() != nil {
		t.Errorf("StandaloneHandler without a standalone entry = non-nil")
	}
	if st := New(h, nil, &Config{Standalone: Family{Port: "8443"}}).StandaloneStatus(); !st.Enabled || st.Path != config.DefaultJSONPath {
		t.Errorf("default standalone status = %+v, want path %s", st, config.DefaultJSONPath)
	}
	var none *Service
	if none.StandaloneHandler() != nil || none.StandaloneStatus().Enabled {
		t.Errorf("nil service: standalone handler/status not off")
	}
}

// TestEnsureParsed pins the unpack guard: a message that already carries its
// question — built from fields, or packed by the bridge — is left exactly as
// it is (Data untouched, the section RRs the same pointers).
func TestEnsureParsed(t *testing.T) {
	req := new(dns.Msg)
	zdnsutil.SetQuestionAny(req, "example.com.", dns.TypeA)
	resp := answer(req)
	rr := resp.Answer[0]
	if err := ensureParsed(resp); err != nil {
		t.Fatalf("ensureParsed: %v", err)
	}
	if resp.Data != nil || resp.Answer[0] != rr {
		t.Errorf("a field-built message was touched: data=%v same_rr=%t", resp.Data != nil, resp.Answer[0] == rr)
	}
	if err := resp.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	if err := ensureParsed(resp); err != nil {
		t.Fatalf("ensureParsed(packed): %v", err)
	}
	if resp.Answer[0] != rr {
		t.Errorf("a packed message with its question was re-parsed")
	}
}

// ecsResponse answers with a scope-limited ECS option riding the response's
// pseudo section (§7.3.2 scope echo shape).
func ecsResponse(req *dns.Msg) *dns.Msg {
	resp := answer(req)
	resp.Pseudo = []dns.RR{&dns.SUBNET{
		Family: dnsutil.IPv4Family, Netmask: 24, Scope: 24,
		Address: netip.MustParseAddr("198.51.100.0").Unmap(),
	}}
	return resp
}

// TestServeJSONAPIWirePrivateCacheControl: the wire representation carries
// the same RFC 7871 §7.3 "private, " Cache-Control the JSON representation
// applies — a scope-limited answer must not advertise shared-cacheable.
func TestServeJSONAPIWirePrivateCacheControl(t *testing.T) {
	h := &stubHandler{build: ecsResponse}
	s, f, next := newTestService(t, h)
	r := jsonReq("/resolve?name=example.com&type=A&ct=application%2Fdns-message&edns_client_subnet=198.51.100.0%2F24")
	rec := serve(t, s, f, next, r)
	if got := rec.Header().Get("Cache-Control"); !strings.HasPrefix(got, "private, ") {
		t.Fatalf("wire Cache-Control = %q, want the private, prefix", got)
	}
}

// TestServeJSONAPIJSONPrivateCacheControl pins the JSON path twin of the
// same rule (the wire path was fixed against this test).
func TestServeJSONAPIJSONPrivateCacheControl(t *testing.T) {
	h := &stubHandler{build: ecsResponse}
	s, f, next := newTestService(t, h)
	r := jsonReq("/resolve?name=example.com&type=A&edns_client_subnet=198.51.100.0%2F24")
	rec := serve(t, s, f, next, r)
	if got := rec.Header().Get("Cache-Control"); !strings.HasPrefix(got, "private, ") {
		t.Fatalf("json Cache-Control = %q, want the private, prefix", got)
	}
	if doc := decode(t, rec); doc["edns_client_subnet"] != "198.51.100.0/24" {
		t.Fatalf("edns_client_subnet = %v, want the scope echo", doc["edns_client_subnet"])
	}
}

// TestServeJSONAPINoECSRenderWithoutQueryECS: the document renders
// edns_client_subnet only when the query carried one (RFC 7871 §7.3 —
// the comment on clientSubnet states the rule the code must follow).
func TestServeJSONAPINoECSRenderWithoutQueryECS(t *testing.T) {
	h := &stubHandler{build: ecsResponse}
	s, f, next := newTestService(t, h)
	r := jsonReq("/resolve?name=example.com&type=A")
	rec := serve(t, s, f, next, r)
	if doc := decode(t, rec); doc["edns_client_subnet"] != nil {
		t.Fatalf("edns_client_subnet = %v with no query ECS — the response's option must not render", doc["edns_client_subnet"])
	}
}

// TestParseECSMappedPrefixRejected: a v4-mapped v6 literal with a v6-form
// prefix length (::ffff:1.2.3.4/128) must be a 400 — unmapped it is IPv4,
// and an RFC 7871 §6 family-1 option with source prefix 128 is invalid.
func TestParseECSMappedPrefixRejected(t *testing.T) {
	v := url.Values{"name": []string{"example.com"}, "edns_client_subnet": []string{"::ffff:1.2.3.4/128"}}
	if _, err := parseRawQuery(v.Encode()); err == nil {
		t.Fatalf("parseQuery accepted ::ffff:1.2.3.4/128 — a family-1 /128 option must be rejected")
	}
}

// TestServeJSONAPICertIdentity pins the mTLS client-name credential (RFC
// 8446 §4.4.2 — armed by certificate.tls client_ca_file on the hosting
// listener): a verified client certificate's "{name}.{domain}" SAN or CN
// names the client, OUTRANKING the client-chosen path and SNI forms; a
// certificate without a usable identity falls back to them.
func TestServeJSONAPICertIdentity(t *testing.T) {
	leaf := &x509.Certificate{
		DNSNames: []string{"alice.dns.example.com"},
		Subject:  pkix.Name{CommonName: "ignored"},
	}
	for _, tc := range []struct {
		name      string
		cert      *x509.Certificate
		path, sni string
		want      string
	}{
		{"SAN wins over path", leaf, "/resolve/bob?name=example.com", "", "alice"},
		{"SAN wins over SNI", leaf, "/resolve?name=example.com", "bob.dns.example.com", "alice"},
		{"CN fallback", &x509.Certificate{Subject: pkix.Name{CommonName: "carol"}}, "/resolve/bob?name=example.com", "", "carol"},
		{"no identity falls back to path", &x509.Certificate{DNSNames: []string{"dns.example.com"}}, "/resolve/bob?name=example.com", "", "bob"},
		{"no certificate keeps path", nil, "/resolve/bob?name=example.com", "", "bob"},
	} {
		h := &stubHandler{build: answer}
		s, f, next := newTestService(t, h)
		r := jsonReq(tc.path)
		if tc.cert != nil {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{tc.cert}, ServerName: tc.sni}
		} else {
			r.TLS = &tls.ConnectionState{ServerName: tc.sni}
		}
		if rec := serve(t, s, f, next, r); rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", tc.name, rec.Code)
		}
		if h.meta == nil || h.meta.ClientName != tc.want {
			t.Errorf("%s: client name = %q, want %q", tc.name, h.meta.ClientName, tc.want)
		}
	}
}

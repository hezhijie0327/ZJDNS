package tls

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	tls "crypto/tls"
	eTLS "gitlab.com/go-extension/tls"
)

// ipCaptureHandler records the client IP the pipeline entry received.
// The write happens on the server's datagram/stream worker goroutine and
// the reads on the test goroutine — a mutex makes the hand-off a real
// synchronization edge (the network round trip in between is invisible to
// the race detector, and to the memory model).
type ipCaptureHandler struct {
	mu   sync.Mutex
	got  net.IP
	name string
}

// shortWriteRecorder simulates http.ResponseWriter's legal partial write:
// n < len with err == nil.
type shortWriteRecorder struct{ header http.Header }

func (h *ipCaptureHandler) capture(ip net.IP, name string) {
	h.mu.Lock()
	h.got, h.name = ip, name
	h.mu.Unlock()
}

func (h *ipCaptureHandler) snapshot() (got net.IP, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.got, h.name
}

func (w *shortWriteRecorder) Header() http.Header {
	if w.header == nil {
		w.header = http.Header{}
	}
	return w.header
}
func (w *shortWriteRecorder) Write(b []byte) (int, error) { return len(b) - 1, nil }
func (w *shortWriteRecorder) WriteHeader(int)             {}

func (h *ipCaptureHandler) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	h.capture(meta.ClientIP, meta.ClientName)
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
			ipGot, _ := h.snapshot()
			if got := ipGot.String(); got != tt.want {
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

// StandaloneHTTPS lifecycle: Start binds every resolved address (a partial
// bind failure must roll back the already-bound ones), a TLS client completes
// a handshake and gets its handler response, and Shutdown stops serving —
// the one runtime path the wiring tests never exercised (they stop at
// "listener constructed").
func TestStandaloneHTTPSStartServeShutdown(t *testing.T) {
	cert, err := generateSelfSignedCert("standalone.test")
	if err != nil {
		t.Fatalf("self-signed cert: %v", err)
	}
	tlsCfg := &eTLS.Config{
		Certificates: []eTLS.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("standalone-ok"))
	})
	// Pick a free port dynamically — ResolveBindAddrs probes every
	// interface address and a fixed port can collide with anything the
	// host runs.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	l := NewStandaloneHTTPS("test-standalone", "Test Standalone", strconv.Itoa(port), handler, tlsCfg)

	// Start blocks until shutdown (it owns the accept loops), so it runs in
	// its own goroutine — the wiring runs it the same way.
	startErr := make(chan error, 1)
	go func() { startErr <- l.Start(t.Context()) }()
	// Wait for the bind to land before the client dials (Start races the
	// caller when run in its own goroutine).
	var dialErr error
	deadline := time.Now().Add(5 * time.Second)
	for {
		if probe, derr := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); derr == nil {
			_ = probe.Close()
			break
		} else {
			dialErr = derr
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener never bound: %v", dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // G402: self-signed test listener
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/dns-query", port))
	if err != nil {
		t.Fatalf("GET after Start: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "standalone-ok" {
		t.Fatalf("GET = %d %q, want 200 standalone-ok", resp.StatusCode, body)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := l.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	// Start returns once Shutdown released its ctx select.
	if err := <-startErr; err != nil {
		t.Fatalf("Start: %v", err)
	}
	// The port refuses after Shutdown (connection reset or refused — both
	// prove the listener closed).
	if resp2, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/dns-query", port)); err == nil {
		_ = resp2.Body.Close()
		t.Fatal("GET after Shutdown succeeded — the listener is still serving")
	}
}

// TestRespondDOHShortWriteWithoutErr pins the error formatting: a partial
// write with a nil error must not render "%!w(<nil>)" — Write may legally
// return n < len with no error, and the format verb needs a branch.
func TestRespondDOHShortWriteWithoutErr(t *testing.T) {
	s := &Server{cfg: &Config{}, handler: &ipCaptureHandler{}}
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	err := s.respondDOH(&shortWriteRecorder{}, query, http.MethodGet)
	if err == nil {
		t.Fatal("a short write produced no error")
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Fatalf("short-write error rendered the nil error: %q", err.Error())
	}
}

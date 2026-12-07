package tls

import (
	"bytes"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
)

// odohTestRoots collects the certificates of httptest TLS servers into one
// trust pool, so a relay built by newODoHRelayTestServer verifies each of
// them.
func odohTestRoots(servers ...*httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, srv := range servers {
		pool.AddCert(srv.Certificate())
	}
	return pool
}

// newODoHRelayTestServer builds a relay-only listener Server around the
// production forwarding client (destination policy included).  A nil roots
// keeps the system trust store, so self-signed targets fail verification.
func newODoHRelayTestServer(roots *x509.CertPool, allowPrivate, skipVerify bool) *Server {
	s := &Server{
		cfg:     &Config{},
		handler: &odohEchoHandler{},
	}
	s.odohTLS = &odohFamily{
		name:               "odoh",
		proto:              config.ProtoODOH,
		mode:               config.ODoHModeRelay,
		targetPath:         config.DefaultODoHTargetPath,
		relayPath:          config.DefaultODoHRelayPath,
		configsPath:        config.DefaultODoHConfigsPath,
		relayAllowPrivate:  allowPrivate,
		relaySkipTLSVerify: skipVerify,
		relayPorts:         map[int]struct{}{config.DefaultODoHRelayAllowPorts[0]: {}},
	}
	s.odohTLS.relayClient = s.newODoHRelayClient(s.odohTLS)
	odohTestTrust(s.odohTLS.relayClient, roots)
	return s
}

// odohTestAllowTargetPort admits the ephemeral target's port on the relay's
// default policy map (production resolves relay_allow_ports at init; tests
// construct Server fields directly).
func odohTestAllowTargetPort(t *testing.T, s *Server, hopHost string) {
	t.Helper()
	if s.odohTLS.relayPorts == nil {
		s.odohTLS.relayPorts = map[int]struct{}{}
	}
	s.odohTLS.relayPorts[odohTargetPortNum(hopHost)] = struct{}{}
}

// odohTestTrust makes the forwarding client trust the given roots.  The
// transport must not have been used yet.
func odohTestTrust(client *http.Client, roots *x509.CertPool) {
	if roots != nil {
		client.Transport.(*http.Transport).TLSClientConfig = &stdtls.Config{RootCAs: roots}
	}
}

// odohTargetStub is a fixed-shape oDoH target — status, content type, body —
// for the response shapes the relay has to gate.  hits counts requests.
func odohTargetStub(t *testing.T, status int, contentType, body string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		//nolint:gosec // G705: fixed test body
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// odohHopHost strips the scheme from an httptest URL: the routing host form
// clients put in targethost.
func odohHopHost(srv *httptest.Server) string {
	return strings.TrimPrefix(srv.URL, "https://")
}

// odohRelayPath builds the relay request path naming the final target.
func odohRelayPath(targetHost string) string {
	q := url.Values{}
	q.Set("targethost", targetHost)
	q.Set("targetpath", config.DefaultODoHTargetPath)
	return config.DefaultODoHRelayPath + "?" + q.Encode()
}

// odohOpenRecorded opens the sealed answer in a relay response and checks it
// is the echo handler's reply to the sealed question.
func odohOpenRecorded(t *testing.T, w *httptest.ResponseRecorder, qctx *odoh.QueryContext) {
	t.Helper()
	rmsg, err := odoh.ParseMessage(w.Body.Bytes())
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	wire, err := qctx.OpenResponse(rmsg)
	if err != nil {
		t.Fatalf("open response: %v", err)
	}
	reply := new(dns.Msg)
	reply.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...) //nolint:gosec // G115: DNS wire length is uint16-bounded
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if !reply.Response || len(reply.Question) != 1 || reply.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected reply: response=%v question=%+v", reply.Response, reply.Question)
	}
}

// TestParseODoHTarget pins the routing rules: exactly targethost and
// targetpath, the target must not name this relay, and the authority
// comparison folds case and the default port.
func TestParseODoHTarget(t *testing.T) {
	tests := []struct {
		name     string
		rawQuery string
		self     string
		wantErr  error
		wantNext string
	}{
		{"plain oDoH", "targethost=example1.com&targetpath=/dns-query", "example.com", nil, "https://example1.com/dns-query"},
		{"loop: target is this relay", "targethost=example.com&targetpath=/dns-query", "example.com", errODoHHopLoop, ""},
		// The target is compared as a URL authority: another port on the
		// same host is another node; an explicit default port and case are
		// folded.
		{"same host, other port", "targethost=example.com:8443&targetpath=/dns-query", "example.com", nil, "https://example.com:8443/dns-query"},
		{"loop: default port and case folded", "targethost=EXAMPLE.com:443&targetpath=/dns-query", "example.com", errODoHHopLoop, ""},
		{"loop: bare IPv6 literal", "targethost=%3A%3A1&targetpath=/dns-query", "::1", errODoHHopLoop, ""},
		// Malformed shapes.
		{"no targetpath", "targethost=example.com", "", errODoHHopInvalid, ""},
		{"no targethost", "targetpath=/dns-query", "", errODoHHopInvalid, ""},
		{"extra parameter", "targethost=example.com&targetpath=/dns-query&extra=1", "", errODoHHopInvalid, ""},
		{"relative targetpath", "targethost=a.com&targetpath=dns-query", "", errODoHHopInvalid, ""},
		{"targetpath traversal", "targethost=a.com&targetpath=/a/../b", "", errODoHHopInvalid, ""},
		{"userinfo smuggle", "targethost=public.example%40private.example&targetpath=/", "", errODoHHopInvalid, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			q, err := url.ParseQuery(tc.rawQuery)
			if err != nil {
				t.Fatalf("parse query: %v", err)
			}
			target, err := parseODoHTarget(q, tc.self)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			next := &url.URL{Scheme: "https", Host: target.host, Path: target.path}
			if got := next.String(); got != tc.wantNext {
				t.Fatalf("target URL = %s, want %s", got, tc.wantNext)
			}
		})
	}
}

// TestOdohParseHopHost pins the routing host grammar and its URL form.
func TestOdohParseHopHost(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr error
	}{
		{"example.com", "example.com", nil},
		{"example.com:8443", "example.com:8443", nil},
		{"1.2.3.4", "1.2.3.4", nil},
		{"[::1]:8443", "[::1]:8443", nil},
		{"[2001:db8::1]", "[2001:db8::1]:443", nil},
		{"2001:db8::1", "[2001:db8::1]:443", nil},
		{"::ffff:1.2.3.4", "[::ffff:1.2.3.4]:443", nil},
		{"", "", errODoHHopEmpty},
		{"[::1]junk", "", errODoHHopInvalid},
		{"[::1]:8443]", "", errODoHHopInvalid},
		{"example.com:", "", errODoHHopInvalid},
		{"example.com:0", "", errODoHHopInvalid},
		{"example.com:65536", "", errODoHHopInvalid},
		{"example.com:https", "", errODoHHopInvalid},
		{":443", "", errODoHHopInvalid},
		{"a..b", "", errODoHHopInvalid},
		{"n0t_v4lid!", "", errODoHHopInvalid},
		{"example.com/dns-query", "", errODoHHopInvalid},
		{"user@example.com", "", errODoHHopInvalid},
		{"example.com#x", "", errODoHHopInvalid},
		{strings.Repeat("a.", 127) + "com", "", errODoHHopInvalid},
	}
	for _, tc := range tests {
		got, err := odohParseHopHost(tc.in)
		if got != tc.want || !errors.Is(err, tc.wantErr) {
			t.Errorf("odohParseHopHost(%q) = %q, %v; want %q, %v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestOdohCheckHopAddr pins the relay destination policy address by address.
func TestOdohCheckHopAddr(t *testing.T) {
	denied := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "100.64.0.1", "100.100.100.200", "100.127.255.254",
		"::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:100.100.100.200",
	}
	for _, s := range denied {
		if err := odohCheckHopAddr(netip.MustParseAddr(s)); !errors.Is(err, errODoHTargetDenied) {
			t.Errorf("odohCheckHopAddr(%s) = %v, want denied", s, err)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"}
	for _, s := range allowed {
		if err := odohCheckHopAddr(netip.MustParseAddr(s)); err != nil {
			t.Errorf("odohCheckHopAddr(%s) = %v, want allowed", s, err)
		}
	}
}

// TestDialODoHRelayPolicy pins the dial-time gate on an IP literal: refused
// before any socket is opened unless private targets are allowed.
func TestDialODoHRelayPolicy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = conn.Close()
		}
	}()

	strict := newODoHRelayTestServer(nil, false, false)
	if _, err := strict.dialODoHRelay(strict.odohTLS, t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, errODoHTargetDenied) {
		t.Fatalf("dial = %v, want denied", err)
	}
	if conns.Load() != 0 {
		t.Fatalf("target accepted %d connections, want 0", conns.Load())
	}

	open := newODoHRelayTestServer(nil, true, false)
	conn, err := open.dialODoHRelay(open.odohTLS, t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial = %v", err)
	}
	_ = conn.Close()
	// The dial returns once the kernel completes the handshake; the accept
	// side is counted separately.
	for range 1000 {
		if conns.Load() == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("target accepted %d connections, want 1", conns.Load())
}

// TestOdohIsMediaType pins the media-type comparison the relay gates on.
func TestOdohIsMediaType(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{config.MimeTypeODOH, true},
		{"Application/Oblivious-Dns-Message", true},
		{config.MimeTypeODOH + "; charset=binary", true},
		{" " + config.MimeTypeODOH, true},
		{dnshttp.MimeType, false},
		{"application/oblivious-dns-message-extra", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := odoh.IsMediaType(tc.value, config.MimeTypeODOH); got != tc.want {
			t.Errorf("IsMediaType(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

// TestServeODoHRelayForward pins the relay happy path against a real TLS
// target: the routing becomes a rebuilt POST carrying no client header, and
// the answer comes back with the RFC 9230 §4.3 response headers.
func TestServeODoHRelayForward(t *testing.T) {
	targetCore, kp := newODoHTestServer(t)
	seen := make(chan *http.Request, 1)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r:
		default:
		}
		targetCore.serveODoH(w, r, targetCore.odohTLS)
	}))
	t.Cleanup(target.Close)
	targetHost := odohHopHost(target)

	relay := newODoHRelayTestServer(odohTestRoots(target), true, false)
	odohTestAllowTargetPort(t, relay, targetHost)
	r, qctx := odohSealedRequest(t, nil, kp, odohRelayPath(targetHost))
	// Media types are case and parameter insensitive.
	r.Header.Set("Content-Type", "Application/Oblivious-Dns-Message; charset=binary")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("Cookie", "id=client-secret")
	r.Header.Set("Forwarded", "for=203.0.113.7")
	r.Header.Set("User-Agent", "client-agent/1.0")
	w := httptest.NewRecorder()
	relay.serveODoH(w, r, relay.odohTLS)

	if w.Code != http.StatusOK {
		t.Fatalf("relay status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !odoh.IsMediaType(ct, config.MimeTypeODOH) {
		t.Fatalf("relay content type = %q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != odohRelayCacheControl {
		t.Fatalf("relay cache-control = %q, want %q", cc, odohRelayCacheControl)
	}
	if ps := w.Header().Get("Proxy-Status"); ps != "received-status=200" {
		t.Fatalf("relay proxy-status = %q", ps)
	}
	odohOpenRecorded(t, w, qctx)

	got := <-seen
	if got.Method != http.MethodPost || got.URL.Path != config.DefaultODoHTargetPath || got.URL.RawQuery != "" {
		t.Fatalf("target saw %s %s?%s, want POST to the bare query path", got.Method, got.URL.Path, got.URL.RawQuery)
	}
	for header, want := range map[string]string{
		"Content-Type":  config.MimeTypeODOH,
		"Accept":        config.MimeTypeODOH,
		"Cache-Control": odohRelayCacheControl,
		"User-Agent":    config.DefaultProjectName + "/" + config.DefaultVersion,
	} {
		if h := got.Header.Get(header); h != want {
			t.Errorf("target saw %s = %q, want %q", header, h, want)
		}
	}
	// RFC 9230 §4.5: nothing identifying the client reaches the target.
	for _, header := range []string{"X-Forwarded-For", "Cookie", "Forwarded"} {
		if h := got.Header.Get(header); h != "" {
			t.Errorf("target saw client header %s = %q", header, h)
		}
	}
}

// TestServeODoHRelayMultiHop forwards a two-hop μODoH chain, client → relay
// A → relay B → target: each relay strips itself and re-indexes the rest, as
// modoh-server does.
func TestServeODoHRelayResponseGate(t *testing.T) {
	_, kp := newODoHTestServer(t)
	tests := []struct {
		name         string
		status       int
		contentType  string
		want         int
		wantStatus   string
		wantNoSecret bool
	}{
		{"unauthorized keeps status, drops body", http.StatusUnauthorized, "text/plain", http.StatusUnauthorized, "received-status=401", true},
		{"forbidden keeps status, drops body", http.StatusForbidden, "application/json", http.StatusForbidden, "received-status=403", true},
		{"success without oDoH type is a gateway error", http.StatusOK, "text/html", http.StatusBadGateway, `error="http_response_error"`, true},
		{"error with oDoH type is relayed verbatim", http.StatusUnauthorized, config.MimeTypeODOH, http.StatusUnauthorized, "received-status=401", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const secret = "target-internal-detail"
			stub := odohTargetStub(t, tc.status, tc.contentType, secret, nil)
			relay := newODoHRelayTestServer(odohTestRoots(stub), true, false)
			odohTestAllowTargetPort(t, relay, odohHopHost(stub))
			r, _ := odohSealedRequest(t, nil, kp, odohRelayPath(odohHopHost(stub)))
			w := httptest.NewRecorder()
			relay.serveODoHRelay(w, r, relay.odohTLS)

			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
			if ps := w.Header().Get("Proxy-Status"); ps != tc.wantStatus {
				t.Fatalf("proxy-status = %q, want %q", ps, tc.wantStatus)
			}
			if relayed := strings.Contains(w.Body.String(), secret); relayed == tc.wantNoSecret {
				t.Fatalf("target body relayed = %v (body %q)", relayed, w.Body.String())
			}
		})
	}
}

// TestServeODoHRelayDestinationPolicy pins the default destination policy at
// the handler: a loopback target is refused before any connection is made
// (403 + http_request_denied) unless relay_allow_private is set.
func TestServeODoHRelayDestinationPolicy(t *testing.T) {
	_, kp := newODoHTestServer(t)
	var hits atomic.Int32
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODOH, "ciphertext", &hits)
	roots := odohTestRoots(stub)

	strict := newODoHRelayTestServer(roots, false, false)
	r, _ := odohSealedRequest(t, nil, kp, odohRelayPath(odohHopHost(stub)))
	w := httptest.NewRecorder()
	strict.serveODoHRelay(w, r, strict.odohTLS)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", w.Code, w.Body.String())
	}
	if ps := w.Header().Get("Proxy-Status"); !strings.Contains(ps, `error="http_request_denied"`) {
		t.Fatalf("proxy-status = %q", ps)
	}
	if hits.Load() != 0 {
		t.Fatalf("target reached %d times, want 0", hits.Load())
	}

	open := newODoHRelayTestServer(roots, true, false)
	odohTestAllowTargetPort(t, open, odohHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, odohRelayPath(odohHopHost(stub)))
	w = httptest.NewRecorder()
	open.serveODoHRelay(w, r, open.odohTLS)
	if w.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allow-private: status = %d, target reached %d times; want 200 once", w.Code, hits.Load())
	}
}

// TestServeODoHRelayVerifiesTargetTLS pins the relay-to-target hop default:
// target certificates are verified, so a self-signed target is unreachable
// until relay_skip_tls_verify is set.
func TestServeODoHRelayVerifiesTargetTLS(t *testing.T) {
	_, kp := newODoHTestServer(t)
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODOH, "ciphertext", nil)
	path := odohRelayPath(odohHopHost(stub))

	verifying := newODoHRelayTestServer(nil, true, false)
	odohTestAllowTargetPort(t, verifying, odohHopHost(stub))
	r, _ := odohSealedRequest(t, nil, kp, path)
	w := httptest.NewRecorder()
	verifying.serveODoHRelay(w, r, verifying.odohTLS)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for an untrusted target certificate (body %q)", w.Code, w.Body.String())
	}
	if ps := w.Header().Get("Proxy-Status"); ps != odohProxyStatusConnFailed {
		t.Fatalf("proxy-status = %q", ps)
	}

	skipping := newODoHRelayTestServer(nil, true, true)
	odohTestAllowTargetPort(t, skipping, odohHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, path)
	w = httptest.NewRecorder()
	skipping.serveODoHRelay(w, r, skipping.odohTLS)
	if w.Code != http.StatusOK || w.Body.String() != "ciphertext" {
		t.Fatalf("skip-verify: status = %d body %q, want 200 ciphertext", w.Code, w.Body.String())
	}
}

// TestServeODoHRelayRejects pins the RFC 9230 §4.1 request checks — every
// rejection carries a Proxy-Status error parameter — and the routing
// rejection for a request naming this relay as its own target (508).  None
// of these reaches the network.
func TestServeODoHRelayRejects(t *testing.T) {
	_, kp := newODoHTestServer(t)
	relay := newODoHRelayTestServer(nil, false, false)
	self := "relay.example"

	tests := []struct {
		name       string
		path       string
		mutate     func(*http.Request)
		want       int
		wantStatus string
	}{
		{"GET", odohRelayPath("a.com"), func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed, odohProxyStatusRequestError},
		{"wrong content type", odohRelayPath("a.com"), func(r *http.Request) { r.Header.Set("Content-Type", dnshttp.MimeType) }, http.StatusUnsupportedMediaType, odohProxyStatusRequestError},
		{"missing targetpath", config.DefaultODoHRelayPath + "?targethost=a.com", nil, http.StatusBadRequest, odohProxyStatusRequestError},
		{"empty body", odohRelayPath("a.com"), func(r *http.Request) { r.Body = http.NoBody }, http.StatusBadRequest, odohProxyStatusRequestError},
		{"loop: target is this relay", odohRelayPath(self), func(r *http.Request) { r.Host = self }, http.StatusLoopDetected, odohProxyStatusRequestError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := odohSealedRequest(t, nil, kp, tc.path)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			relay.serveODoHRelay(w, r, relay.odohTLS)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
			if ps := w.Header().Get("Proxy-Status"); ps != tc.wantStatus {
				t.Fatalf("proxy-status = %q, want %q", ps, tc.wantStatus)
			}
		})
	}
}

// TestServeODoHRelayPortPolicy pins the fail-closed target-port gate: the
// default policy admits 443 only, an explicit relay_allow_ports replaces it,
// and a denied port never reaches the destination (the relay dials TLS to
// whatever port the client names — unrestricted, it doubles as a
// public-internet port prober).
func TestServeODoHRelayPortPolicy(t *testing.T) {
	_, kp := newODoHTestServer(t)
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODOH, "ciphertext", nil)
	path := odohRelayPath(odohHopHost(stub))

	// Default policy (443 only): the ephemeral stub port is denied without
	// even resolving the host.
	denied := newODoHRelayTestServer(nil, true, false)
	r, _ := odohSealedRequest(t, nil, kp, path)
	w := httptest.NewRecorder()
	denied.serveODoHRelay(w, r, denied.odohTLS)
	if w.Code != http.StatusForbidden {
		t.Fatalf("default policy: status = %d, want 403 for a non-443 target port", w.Code)
	}

	// An explicit allowlist replaces the default and admits the port.
	allowed := newODoHRelayTestServer(odohTestRoots(stub), true, false)
	odohTestAllowTargetPort(t, allowed, odohHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, path)
	w = httptest.NewRecorder()
	allowed.serveODoHRelay(w, r, allowed.odohTLS)
	if w.Code != http.StatusOK {
		t.Fatalf("explicit allowlist: status = %d, want 200 once the stub port is admitted", w.Code)
	}
}

// TestRouteODOHCustomRelayPath pins relay_path configurability: the relay is
// matched at the configured path while the default root path stops routing.
// The loop check (targethost naming the relay itself, 508 before any dial)
// proves the request reached the relay handler without touching the network.
func TestRouteODOHCustomRelayPath(t *testing.T) {
	s := newODoHRelayTestServer(nil, false, false)
	s.odohTLS.relayPath = "/relay"
	post := func(path, host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path+"?targethost="+host+"&targetpath=/", bytes.NewReader([]byte("x")))
		r.Header.Set("Content-Type", config.MimeTypeODOH)
		r.Host = host
		w := httptest.NewRecorder()
		s.routeODOH(w, r, s.odohTLS)
		return w
	}
	if w := post("/relay", "relay.local"); w.Code != http.StatusLoopDetected {
		t.Fatalf("relay request at /relay: status %d, want 508 from the loop check", w.Code)
	}
	if w := post("/", "relay.local"); w.Code == http.StatusLoopDetected {
		t.Fatal("the default root path must not route when relay_path is /relay")
	}
}

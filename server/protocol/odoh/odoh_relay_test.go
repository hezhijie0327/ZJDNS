package odoh

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	odohcrypto "zjdns/internal/odoh"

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
func newODoHRelayTestServer(t *testing.T, roots *x509.CertPool, allowPrivate, skipVerify bool) *Service {
	t.Helper()
	policy := &config.RelayPolicy{}
	if allowPrivate {
		policy.Addresses = &config.RelayAddresses{Allow: []string{"127.0.0.0/8", "::1"}}
	}
	targets, err := policy.Compile()
	if err != nil {
		t.Fatalf("relay policy: %v", err)
	}
	s := &Service{handler: &odohEchoHandler{}}
	s.dohFamily = &familyState{
		proto:              config.ProtoODoH,
		name:               "odoh",
		relayLabel:         config.ProtoODoHRelay,
		mode:               config.ODoHModeRelay,
		targetPath:         config.DefaultODoHTargetPath,
		relayPath:          config.DefaultODoHRelayPath,
		configsPath:        config.DefaultODoHConfigsPath,
		relayTargets:       targets,
		relaySkipTLSVerify: skipVerify,
	}
	s.dohFamily.relayClient = s.newRelayClient(s.dohFamily)
	odohTestTrust(s.dohFamily.relayClient, roots)
	return s
}

// odohTestAllowTargetPort recompiles the relay's destination policy with
// the ephemeral target's port added to the 443 default (production resolves
// allow_ports at init; tests construct Server fields directly).
func odohTestAllowTargetPort(t *testing.T, s *Service, allowPrivate bool, hopHost string) {
	t.Helper()
	_, port, err := net.SplitHostPort(hopHost)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", hopHost, err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatalf("port %q: %v", port, err)
	}
	ports := append([]int(nil), config.DefaultRelayAllowPorts...)
	ports = append(ports, n)
	allow := make([]config.RelayPort, len(ports))
	for i, v := range ports {
		allow[i] = config.RelayPort{Lo: uint16(v), Hi: uint16(v)} //nolint:gosec // G115: SplitHostPort/Atoi-bounded ports
	}
	policy := &config.RelayPolicy{Ports: &config.RelayPorts{Allow: allow}}
	if allowPrivate {
		policy.Addresses = &config.RelayAddresses{Allow: []string{"127.0.0.0/8", "::1"}}
	}
	targets, err := policy.Compile()
	if err != nil {
		t.Fatalf("relay policy: %v", err)
	}
	s.dohFamily.relayTargets = targets
}

// odohTestTrust makes the forwarding client trust the given roots.  The
// transport must not have been used yet.
func odohTestTrust(client *http.Client, roots *x509.CertPool) {
	if roots != nil {
		client.Transport.(*http.Transport).TLSClientConfig = &stdtls.Config{RootCAs: roots}
	}
}

// odohTargetStub is a fixed-shape ODoH target — status, content type, body —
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
func relayHopHost(srv *httptest.Server) string {
	return strings.TrimPrefix(srv.URL, "https://")
}

// odohRelayPath builds the relay request path naming the final target.
func relayPath(targetHost string) string {
	q := url.Values{}
	q.Set("targethost", targetHost)
	q.Set("targetpath", config.DefaultODoHTargetPath)
	return config.DefaultODoHRelayPath + "?" + q.Encode()
}

// odohOpenRecorded opens the sealed answer in a relay response and checks it
// is the echo handler's reply to the sealed question.
func odohOpenRecorded(t *testing.T, w *httptest.ResponseRecorder, qctx *odohcrypto.QueryContext) {
	t.Helper()
	rmsg, err := odohcrypto.ParseMessage(w.Body.Bytes())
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
		{"plain ODoH", "targethost=example1.com&targetpath=/dns-query", "example.com", nil, "https://example1.com/dns-query"},
		{"loop: target is this relay", "targethost=example.com&targetpath=/dns-query", "example.com", errHopLoop, ""},
		// The target is compared as a URL authority: another port on the
		// same host is another node; an explicit default port and case are
		// folded.
		{"same host, other port", "targethost=example.com:8443&targetpath=/dns-query", "example.com", nil, "https://example.com:8443/dns-query"},
		{"loop: default port and case folded", "targethost=EXAMPLE.com:443&targetpath=/dns-query", "example.com", errHopLoop, ""},
		{"loop: bare IPv6 literal", "targethost=%3A%3A1&targetpath=/dns-query", "::1", errHopLoop, ""},
		// Malformed shapes.
		{"no targetpath", "targethost=example.com", "", errHopInvalid, ""},
		{"no targethost", "targetpath=/dns-query", "", errHopInvalid, ""},
		{"extra parameter", "targethost=example.com&targetpath=/dns-query&extra=1", "", errHopInvalid, ""},
		{"relative targetpath", "targethost=a.com&targetpath=dns-query", "", errHopInvalid, ""},
		{"targetpath traversal", "targethost=a.com&targetpath=/a/../b", "", errHopInvalid, ""},
		{"userinfo smuggle", "targethost=public.example%40private.example&targetpath=/", "", errHopInvalid, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			target, err := parseRelayTarget(tc.rawQuery, tc.self)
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
		{"", "", errHopInvalid},
		{"[::1]junk", "", errHopInvalid},
		{"[::1]:8443]", "", errHopInvalid},
		{"example.com:", "", errHopInvalid},
		{"example.com:0", "", errHopInvalid},
		{"example.com:65536", "", errHopInvalid},
		{"example.com:https", "", errHopInvalid},
		{":443", "", errHopInvalid},
		{"a..b", "", errHopInvalid},
		{"n0t_v4lid!", "", errHopInvalid},
		{"example.com/dns-query", "", errHopInvalid},
		{"user@example.com", "", errHopInvalid},
		{"example.com#x", "", errHopInvalid},
		{strings.Repeat("a.", 127) + "com", "", errHopInvalid},
	}
	for _, tc := range tests {
		got, _, _, err := parseHopHost(tc.in)
		if got != tc.want || !errors.Is(err, tc.wantErr) {
			t.Errorf("parseHopHost(%q) = %q, %v; want %q, %v", tc.in, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestOdohCheckHopAddr pins the shared relay destination policy address by
// address — through the same compiled gate (config.CompiledRelayPolicy)
// the DNSCrypt relay runs, including the TEST-NET and CGN entries of the
// §10.3 table.
func TestOdohCheckHopAddr(t *testing.T) {
	gate := func(t *testing.T, p *config.RelayPolicy) *config.CompiledRelayPolicy {
		t.Helper()
		c, err := p.Compile()
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		return c
	}
	def := gate(t, &config.RelayPolicy{})
	denied := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "100.64.0.1", "100.100.100.200", "100.127.255.254",
		"192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1",
		"::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:100.100.100.200",
	}
	for _, s := range denied {
		if err := def.CheckAddress(netip.MustParseAddr(s)); err == nil {
			t.Errorf("CheckAddress(%s) = nil, want denied", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "2606:4700::1111", "::ffff:1.1.1.1"}
	for _, s := range allowed {
		if err := def.CheckAddress(netip.MustParseAddr(s)); err != nil {
			t.Errorf("CheckAddress(%s) = %v, want allowed", s, err)
		}
	}
	// The opt-ins: the address allowlist admits the lab nets and loopback
	// by listing them (never link-local or the special-use floor); a wide
	// allow entry (/0) lifts everything — the WARP range included.
	wide := gate(t, &config.RelayPolicy{Addresses: &config.RelayAddresses{
		Allow: []string{"0.0.0.0/0", "::/0"},
	}})
	for _, s := range []string{"100.64.0.1", "169.254.169.254", "192.0.2.1", "127.0.0.1"} {
		if err := wide.CheckAddress(netip.MustParseAddr(s)); err != nil {
			t.Errorf("CheckAddress(%s, /0 allow) = %v, want allowed", s, err)
		}
	}
	lab := gate(t, &config.RelayPolicy{Addresses: &config.RelayAddresses{
		Allow: []string{"127.0.0.0/8", "10.0.0.0/8"},
	}})
	for _, s := range []string{"127.0.0.1", "10.0.0.1"} {
		if err := lab.CheckAddress(netip.MustParseAddr(s)); err != nil {
			t.Errorf("CheckAddress(%s, allow) = %v, want allowed", s, err)
		}
	}
	// Unlisted addresses default-deny under a non-empty allow list.
	for _, s := range []string{"100.64.0.1", "169.254.169.254", "192.0.2.1"} {
		if err := lab.CheckAddress(netip.MustParseAddr(s)); err == nil {
			t.Errorf("CheckAddress(%s, allow) = nil, want denied", s)
		}
	}
	// An explicit allow entry admits its addresses outright — the CGN /
	// WARP range included (the operator declaring it reachable declares
	// it for every relay client).
	cgnAllow := gate(t, &config.RelayPolicy{Addresses: &config.RelayAddresses{
		Allow: []string{"100.64.0.0/10"},
	}})
	if err := cgnAllow.CheckAddress(netip.MustParseAddr("100.100.100.200")); err != nil {
		t.Errorf("CheckAddress(100.100.100.200, cgn allow) = %v, want allowed", err)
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

	strict := newODoHRelayTestServer(t, nil, false, false)
	if _, err := strict.dialRelay(strict.dohFamily, t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, errTargetDenied) {
		t.Fatalf("dial = %v, want denied", err)
	}
	if conns.Load() != 0 {
		t.Fatalf("target accepted %d connections, want 0", conns.Load())
	}

	open := newODoHRelayTestServer(t, nil, true, false)
	conn, err := open.dialRelay(open.dohFamily, t.Context(), "tcp", ln.Addr().String())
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
		{config.MimeTypeODoH, true},
		{"Application/Oblivious-Dns-Message", true},
		{config.MimeTypeODoH + "; charset=binary", true},
		{" " + config.MimeTypeODoH, true},
		{dnshttp.MimeType, false},
		{"application/oblivious-dns-message-extra", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := odohcrypto.IsMediaType(tc.value, config.MimeTypeODoH); got != tc.want {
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
		targetCore.dispatch(w, r, targetCore.dohFamily)
	}))
	t.Cleanup(target.Close)
	targetHost := relayHopHost(target)

	relay := newODoHRelayTestServer(t, odohTestRoots(target), true, false)
	odohTestAllowTargetPort(t, relay, true, targetHost)
	r, qctx := odohSealedRequest(t, nil, kp, relayPath(targetHost))
	// Media types are case and parameter insensitive.
	r.Header.Set("Content-Type", "Application/Oblivious-Dns-Message; charset=binary")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("Cookie", "id=client-secret")
	r.Header.Set("Forwarded", "for=203.0.113.7")
	r.Header.Set("User-Agent", "client-agent/1.0")
	w := httptest.NewRecorder()
	relay.dispatch(w, r, relay.dohFamily)

	if w.Code != http.StatusOK {
		t.Fatalf("relay status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !odohcrypto.IsMediaType(ct, config.MimeTypeODoH) {
		t.Fatalf("relay content type = %q", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != relayCacheControl {
		t.Fatalf("relay cache-control = %q, want %q", cc, relayCacheControl)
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
		"Content-Type":  config.MimeTypeODoH,
		"Accept":        config.MimeTypeODoH,
		"Cache-Control": relayCacheControl,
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
		{"success without ODoH type is a gateway error", http.StatusOK, "text/html", http.StatusBadGateway, `error="http_response_error"`, true},
		{"error with ODoH type is relayed verbatim", http.StatusUnauthorized, config.MimeTypeODoH, http.StatusUnauthorized, "received-status=401", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const secret = "target-internal-detail"
			stub := odohTargetStub(t, tc.status, tc.contentType, secret, nil)
			relay := newODoHRelayTestServer(t, odohTestRoots(stub), true, false)
			odohTestAllowTargetPort(t, relay, true, relayHopHost(stub))
			r, _ := odohSealedRequest(t, nil, kp, relayPath(relayHopHost(stub)))
			w := httptest.NewRecorder()
			relay.serveRelay(w, r, relay.dohFamily)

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
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODoH, "ciphertext", &hits)
	roots := odohTestRoots(stub)

	strict := newODoHRelayTestServer(t, roots, false, false)
	r, _ := odohSealedRequest(t, nil, kp, relayPath(relayHopHost(stub)))
	w := httptest.NewRecorder()
	strict.serveRelay(w, r, strict.dohFamily)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", w.Code, w.Body.String())
	}
	if ps := w.Header().Get("Proxy-Status"); !strings.Contains(ps, `error="http_request_denied"`) {
		t.Fatalf("proxy-status = %q", ps)
	}
	if hits.Load() != 0 {
		t.Fatalf("target reached %d times, want 0", hits.Load())
	}

	open := newODoHRelayTestServer(t, roots, true, false)
	odohTestAllowTargetPort(t, open, true, relayHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, relayPath(relayHopHost(stub)))
	w = httptest.NewRecorder()
	open.serveRelay(w, r, open.dohFamily)
	if w.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("allow-private: status = %d, target reached %d times; want 200 once", w.Code, hits.Load())
	}
}

// TestServeODoHRelayVerifiesTargetTLS pins the relay-to-target hop default:
// target certificates are verified, so a self-signed target is unreachable
// until relay_skip_tls_verify is set.
func TestServeODoHRelayVerifiesTargetTLS(t *testing.T) {
	_, kp := newODoHTestServer(t)
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODoH, "ciphertext", nil)
	path := relayPath(relayHopHost(stub))

	verifying := newODoHRelayTestServer(t, nil, true, false)
	odohTestAllowTargetPort(t, verifying, true, relayHopHost(stub))
	r, _ := odohSealedRequest(t, nil, kp, path)
	w := httptest.NewRecorder()
	verifying.serveRelay(w, r, verifying.dohFamily)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for an untrusted target certificate (body %q)", w.Code, w.Body.String())
	}
	if ps := w.Header().Get("Proxy-Status"); ps != proxyStatusConnFailed {
		t.Fatalf("proxy-status = %q", ps)
	}

	skipping := newODoHRelayTestServer(t, nil, true, true)
	odohTestAllowTargetPort(t, skipping, true, relayHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, path)
	w = httptest.NewRecorder()
	skipping.serveRelay(w, r, skipping.dohFamily)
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
	relay := newODoHRelayTestServer(t, nil, false, false)
	self := "relay.example"

	tests := []struct {
		name       string
		path       string
		mutate     func(*http.Request)
		want       int
		wantStatus string
	}{
		{"GET", relayPath("a.com"), func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed, proxyStatusRequestError},
		{"wrong content type", relayPath("a.com"), func(r *http.Request) { r.Header.Set("Content-Type", dnshttp.MimeType) }, http.StatusUnsupportedMediaType, proxyStatusRequestError},
		{"missing targetpath", config.DefaultODoHRelayPath + "?targethost=a.com", nil, http.StatusBadRequest, proxyStatusRequestError},
		{"empty body", relayPath("a.com"), func(r *http.Request) { r.Body = http.NoBody }, http.StatusBadRequest, proxyStatusRequestError},
		{"loop: target is this relay", relayPath(self), func(r *http.Request) { r.Host = self }, http.StatusLoopDetected, proxyStatusRequestError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := odohSealedRequest(t, nil, kp, tc.path)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			relay.serveRelay(w, r, relay.dohFamily)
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
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODoH, "ciphertext", nil)
	path := relayPath(relayHopHost(stub))

	// Default policy (443 only): the ephemeral stub port is denied without
	// even resolving the host.
	denied := newODoHRelayTestServer(t, nil, true, false)
	r, _ := odohSealedRequest(t, nil, kp, path)
	w := httptest.NewRecorder()
	denied.serveRelay(w, r, denied.dohFamily)
	if w.Code != http.StatusForbidden {
		t.Fatalf("default policy: status = %d, want 403 for a non-443 target port", w.Code)
	}

	// An explicit allowlist replaces the default and admits the port.
	allowed := newODoHRelayTestServer(t, odohTestRoots(stub), true, false)
	odohTestAllowTargetPort(t, allowed, true, relayHopHost(stub))
	r, _ = odohSealedRequest(t, nil, kp, path)
	w = httptest.NewRecorder()
	allowed.serveRelay(w, r, allowed.dohFamily)
	if w.Code != http.StatusOK {
		t.Fatalf("explicit allowlist: status = %d, want 200 once the stub port is admitted", w.Code)
	}
}

// TestRouteODoHCustomRelayPath pins relay_path configurability: the relay is
// matched at the configured path while the default root path stops routing.
// The loop check (targethost naming the relay itself, 508 before any dial)
// proves the request reached the relay handler without touching the network.
func TestRouteODoHCustomRelayPath(t *testing.T) {
	s := newODoHRelayTestServer(t, nil, false, false)
	s.dohFamily.relayPath = "/relay"
	post := func(path, host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, path+"?targethost="+host+"&targetpath=/", bytes.NewReader([]byte("x")))
		r.Header.Set("Content-Type", config.MimeTypeODoH)
		r.Host = host
		w := httptest.NewRecorder()
		s.dispatch(w, r, s.dohFamily)
		return w
	}
	if w := post("/relay", "relay.local"); w.Code != http.StatusLoopDetected {
		t.Fatalf("relay request at /relay: status %d, want 508 from the loop check", w.Code)
	}
	if w := post("/", "relay.local"); w.Code == http.StatusLoopDetected {
		t.Fatal("the default root path must not route when relay_path is /relay")
	}
}

// A relay-to-self chain cannot close: the 508 gate compares the client-named
// targethost against the request's Host (both attacker-controlled, so an
// alias-name or IP-literal self-target passes hop 1), but the forwarded
// request never carries routing parameters — the URL is rebuilt with
// Path only, and a `?` inside targetpath re-escapes on the wire (%3F), so
// hop 2's parse finds no targethost and rejects with errHopInvalid.  One
// relay-to-own-target hop can complete; no loop amplifies behind it.
func TestRelayForwardCannotCloseALoop(t *testing.T) {
	// The alias form passes hop 1's authority gate (name ≠ Host).
	const self = "self.example.net"
	raw := "targethost=" + self + "&targetpath=" + url.QueryEscape("/proxy?targethost="+self)
	target, err := parseRelayTarget(raw, "attacker.invalid")
	if err != nil {
		t.Fatalf("hop-1 gate rejected the alias form: %v", err)
	}
	if target.name != self || target.path != "/proxy?targethost="+self {
		t.Fatalf("unexpected target: %+v", target)
	}

	// The forward rebuilds the URL from the validated path — the wire form
	// is what hop 2 receives.
	next := &url.URL{Scheme: "https", Host: net.JoinHostPort("203.0.113.7", "443"), Path: target.path}
	wire, err := url.ParseRequestURI(next.String())
	if err != nil {
		t.Fatalf("forward URL unparsable: %v", err)
	}
	if wire.RawQuery != "" {
		t.Fatalf("hop 2 received routing parameters (%q) — the loop would close", wire.RawQuery)
	}
	if _, err := parseRelayTarget(wire.RawQuery, wire.Host); !errors.Is(err, errHopInvalid) {
		t.Fatalf("hop 2 accepted a routing request without parameters: %v", err)
	}
}

// An alias / IP-literal self-target passes the string authority gate (the
// Host header is client-controlled), so the relay dials its own listener —
// the chain cannot loop (the forwarded request carries no routing
// parameters), but the 508 contract should hold for the resolved address
// too: compare the validated dial IP+port with the local address the
// request arrived on (set by every HTTP stack as LocalAddrContextKey).
func TestServeODoHRelayRejectsSelfIP(t *testing.T) {
	_, kp := newODoHTestServer(t)
	var hits atomic.Int32
	stub := odohTargetStub(t, http.StatusOK, config.MimeTypeODoH, "ciphertext", &hits)
	roots := odohTestRoots(stub)
	relay := newODoHRelayTestServer(t, roots, true, false)
	host := relayHopHost(stub)
	odohTestAllowTargetPort(t, relay, true, host)
	_, portStr, err := net.SplitHostPort(host)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	r, _ := odohSealedRequest(t, nil, kp, relayPath(host))
	r.Host = "alias.invalid" // the authority gate compares two client strings — passes
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey,
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}))
	w := httptest.NewRecorder()
	relay.serveRelay(w, r, relay.dohFamily)
	if w.Code != http.StatusLoopDetected {
		t.Fatalf("self-target by resolved address: status = %d, want 508 (body %q)", w.Code, w.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("self-target reached the target %d times, want 0", hits.Load())
	}
}

// TestServeODoHRelayResponseBoundedByRequest pins the request-relative
// anti-amplification cap: the forwarded response body is bounded by the
// request's own size plus an envelope margin — the DNSCrypt relay's
// ≤-query rule.  An absolute 64 KB ceiling let a ~100 B request draw a
// 64 KB response through the relay (a bandwidth-mule asymmetry).
func TestServeODoHRelayResponseBoundedByRequest(t *testing.T) {
	targetCore, kp := newODoHTestServer(t)
	_ = targetCore
	const padding = 64 * 1024
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", config.MimeTypeODoH)
		_, _ = w.Write(make([]byte, padding))
	}))
	t.Cleanup(target.Close)
	targetHost := relayHopHost(target)

	relay := newODoHRelayTestServer(t, odohTestRoots(target), true, false)
	odohTestAllowTargetPort(t, relay, true, targetHost)
	r, _ := odohSealedRequest(t, nil, kp, relayPath(targetHost))
	w := httptest.NewRecorder()
	relay.dispatch(w, r, relay.dohFamily)

	if w.Code != http.StatusOK {
		t.Fatalf("relay status = %d", w.Code)
	}
	// The sealed query rides in ~1 KB; the forwarded body must be bounded
	// by it plus the envelope margin — 2 KB is generous.  The pre-fix
	// absolute ceiling forwarded the whole 64 KB.
	if got := w.Body.Len(); got >= 2048 {
		t.Fatalf("relay forwarded %d bytes for a ~1 KB request — the response cap is absolute, not request-relative", got)
	}
}

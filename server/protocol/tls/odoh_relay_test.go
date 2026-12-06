package tls

import (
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
		cfg:                   &Config{ODoHRelaySkipTLSVerify: skipVerify},
		handler:               &odohEchoHandler{},
		odohMode:              config.ODoHModeRelay,
		odohQueryPath:         config.DefaultODoHQueryPath,
		odohRelayAllowPrivate: allowPrivate,
	}
	s.odohRelayClient = s.newODoHRelayClient()
	odohTestTrust(s.odohRelayClient, roots)
	return s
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

// odohRelayPath builds the relay request path for a chain: the final target
// followed by the relays to traverse (host, path pairs).
func odohRelayPath(targetHost string, relays ...odohHop) string {
	q := url.Values{}
	q.Set("targethost", targetHost)
	q.Set("targetpath", config.DefaultODoHQueryPath)
	for i, hop := range relays {
		q.Set(odohRelayParam("relayhost", i+1), hop.host)
		q.Set(odohRelayParam("relaypath", i+1), hop.path)
	}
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

// TestParseODoHRoute pins the routing rules and the next-hop URL against
// modoh-server's own cases: its is_looped_test loop set, its
// test_build_next_hop_url URLs byte for byte (the re-indexed μODoH chain and
// the too-many-subsequent-nodes cut), plus the malformed shapes.
func TestParseODoHRoute(t *testing.T) {
	const (
		plain      = "targethost=example1.com&targetpath=/dns-query"
		oneRelay   = "targethost=example2.com&targetpath=/dns-query&relayhost[1]=example3.com&relaypath[1]=/proxy"
		twoRelays  = "targethost=example2.com&targetpath=/dns-query&relayhost[1]=example3.com&relaypath[1]=/proxy&relayhost[2]=example4.com&relaypath[2]=/proxy"
		threeRelay = "targethost=example2.com&targetpath=/dns-query&relayhost[1]=example3.com&relaypath[1]=/proxy&relayhost[2]=example4.com&relaypath[2]=/proxy&relayhost[3]=example5.com&relaypath[3]=/proxy"
	)
	tests := []struct {
		name     string
		rawQuery string
		self     string
		wantErr  error
		wantNext string
	}{
		// modoh-server test_build_next_hop_url.
		{"plain oDoH", plain, "example.com", nil, "https://example1.com/dns-query"},
		{"one relay", oneRelay, "example1.com", nil, "https://example3.com/proxy?targethost=example2.com&targetpath=%2Fdns-query"},
		{"two relays re-index", twoRelays, "example1.com", nil, "https://example3.com/proxy?relayhost%5B1%5D=example4.com&relaypath%5B1%5D=%2Fproxy&targethost=example2.com&targetpath=%2Fdns-query"},
		{"three relays is one too many", threeRelay, "example1.com", errODoHHopTooMany, ""},
		// modoh-server is_looped_test.
		{"loop: target is this relay", "targethost=example.com&targetpath=/dns-query", "example.com", errODoHHopLoop, ""},
		{"loop: target is this relay, trailing slash", "targethost=example.com&targetpath=/&relayhost[1]=example.com&relaypath[1]=/proxy", "example.com", errODoHHopLoop, ""},
		{"loop: every node is this relay", "targethost=example.com&targetpath=/dns-query&relayhost[1]=example.com&relaypath[1]=/proxy&relayhost[2]=example.com&relaypath[2]=/proxy", "example.com", errODoHHopLoop, ""},
		{"loop: target repeats a relay", "targethost=example.com&targetpath=/dns-query&relayhost[1]=example.com&relaypath[1]=/proxy&relayhost[2]=example.com&relaypath[2]=/proxy", "example1.com", errODoHHopLoop, ""},
		{"loop: last relay is this relay", "targethost=example.com&targetpath=/dns-query&relayhost[1]=example2.com&relaypath[1]=/proxy&relayhost[2]=example.com&relaypath[2]=/proxy", "example.com", errODoHHopLoop, ""},
		{"loop: target repeats this relay among relays", "targethost=example.com&targetpath=/dns-query&relayhost[1]=example1.com&relaypath[1]=/proxy&relayhost[2]=example2.com&relaypath[2]=/proxy", "example.com", errODoHHopLoop, ""},
		{"no loop", twoRelays, "example1.com", nil, "https://example3.com/proxy?relayhost%5B1%5D=example4.com&relaypath%5B1%5D=%2Fproxy&targethost=example2.com&targetpath=%2Fdns-query"},
		// Nodes are compared as URL authorities: another port on the same
		// host is another node; an explicit default port and case are not.
		{"same host, other port", "targethost=example.com:8443&targetpath=/dns-query", "example.com", nil, "https://example.com:8443/dns-query"},
		{"loop: default port and case folded", "targethost=EXAMPLE.com:443&targetpath=/dns-query", "example.com", errODoHHopLoop, ""},
		{"loop: bare IPv6 literal", "targethost=%3A%3A1&targetpath=/dns-query", "::1", errODoHHopLoop, ""},
		// Malformed shapes.
		{"no targetpath", "targethost=example.com", "", errODoHHopInvalid, ""},
		{"no targethost", "targetpath=/dns-query", "", errODoHHopInvalid, ""},
		{"unpaired relaypath", "targethost=a.com&targetpath=/&relaypath[1]=/proxy", "", errODoHHopInvalid, ""},
		{"relay without a path", "targethost=a.com&targetpath=/&relayhost[1]=b.com", "", errODoHHopInvalid, ""},
		{"relay index gap", "targethost=a.com&targetpath=/&relayhost[1]=b.com&relaypath[1]=/p&relayhost[2]=c.com&relayhost[3]=d.com", "", errODoHHopInvalid, ""},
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
			rt, err := parseODoHRoute(q, tc.self)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if got := rt.nextHopURL().String(); got != tc.wantNext {
				t.Fatalf("next hop = %s, want %s", got, tc.wantNext)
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
	if _, err := strict.dialODoHRelay(t.Context(), "tcp", ln.Addr().String()); !errors.Is(err, errODoHTargetDenied) {
		t.Fatalf("dial = %v, want denied", err)
	}
	if conns.Load() != 0 {
		t.Fatalf("target accepted %d connections, want 0", conns.Load())
	}

	open := newODoHRelayTestServer(nil, true, false)
	conn, err := open.dialODoHRelay(t.Context(), "tcp", ln.Addr().String())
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
		{"application/dns-message", false},
		{"application/oblivious-dns-message-extra", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := odohIsMediaType(tc.value, config.MimeTypeODOH); got != tc.want {
			t.Errorf("odohIsMediaType(%q) = %v, want %v", tc.value, got, tc.want)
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
		targetCore.serveODoH(w, r)
	}))
	t.Cleanup(target.Close)
	targetHost := odohHopHost(target)

	relay := newODoHRelayTestServer(odohTestRoots(target), true, false)
	r, qctx := odohSealedRequest(t, nil, kp, odohRelayPath(targetHost))
	// Media types are case and parameter insensitive.
	r.Header.Set("Content-Type", "Application/Oblivious-Dns-Message; charset=binary")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("Cookie", "id=client-secret")
	r.Header.Set("Forwarded", "for=203.0.113.7")
	r.Header.Set("User-Agent", "client-agent/1.0")
	w := httptest.NewRecorder()
	relay.serveODoH(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("relay status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !odohIsMediaType(ct, config.MimeTypeODOH) {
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
	if got.Method != http.MethodPost || got.URL.Path != config.DefaultODoHQueryPath || got.URL.RawQuery != "" {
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
func TestServeODoHRelayMultiHop(t *testing.T) {
	targetCore, kp := newODoHTestServer(t)
	target := httptest.NewTLSServer(http.HandlerFunc(targetCore.serveODoH))
	t.Cleanup(target.Close)
	targetHost := odohHopHost(target)

	seen := make(chan *http.Request, 1)
	relayB := newODoHRelayTestServer(nil, true, false)
	srvB := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r:
		default:
		}
		relayB.serveODoH(w, r)
	}))
	t.Cleanup(srvB.Close)
	odohTestTrust(relayB.odohRelayClient, odohTestRoots(target))

	relayA := newODoHRelayTestServer(odohTestRoots(srvB), true, false)
	r, qctx := odohSealedRequest(t, nil, kp, odohRelayPath(targetHost, odohHop{host: odohHopHost(srvB), path: config.DefaultODoHRelayPath}))
	w := httptest.NewRecorder()
	relayA.serveODoH(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("chain status = %d body=%s", w.Code, w.Body.String())
	}
	odohOpenRecorded(t, w, qctx)

	got := <-seen
	wantQuery := "targethost=" + url.QueryEscape(targetHost) + "&targetpath=%2Fdns-query"
	if got.URL.Path != config.DefaultODoHRelayPath || got.URL.RawQuery != wantQuery {
		t.Fatalf("relay B saw %s?%s, want /proxy?%s", got.URL.Path, got.URL.RawQuery, wantQuery)
	}
}

// TestServeODoHRelayResponseGate pins the RFC 9230 §4.3 response rules: a
// target's error status reaches the client without the target's error body,
// and a successful response without the oDoH media type is a 502.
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
			r, _ := odohSealedRequest(t, nil, kp, odohRelayPath(odohHopHost(stub)))
			w := httptest.NewRecorder()
			relay.serveODoHRelay(w, r)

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
	strict.serveODoHRelay(w, r)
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
	r, _ = odohSealedRequest(t, nil, kp, odohRelayPath(odohHopHost(stub)))
	w = httptest.NewRecorder()
	open.serveODoHRelay(w, r)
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
	r, _ := odohSealedRequest(t, nil, kp, path)
	w := httptest.NewRecorder()
	verifying.serveODoHRelay(w, r)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for an untrusted target certificate (body %q)", w.Code, w.Body.String())
	}
	if ps := w.Header().Get("Proxy-Status"); ps != odohProxyStatusConnFailed {
		t.Fatalf("proxy-status = %q", ps)
	}

	skipping := newODoHRelayTestServer(nil, true, true)
	r, _ = odohSealedRequest(t, nil, kp, path)
	w = httptest.NewRecorder()
	skipping.serveODoHRelay(w, r)
	if w.Code != http.StatusOK || w.Body.String() != "ciphertext" {
		t.Fatalf("skip-verify: status = %d body %q, want 200 ciphertext", w.Code, w.Body.String())
	}
}

// TestServeODoHRelayRejects pins the RFC 9230 §4.1 request checks — every
// rejection carries a Proxy-Status error parameter — and the μODoH routing
// rejections: a chain naming this relay again is 508, an over-long one 400.
// None of these reaches the network.
func TestServeODoHRelayRejects(t *testing.T) {
	_, kp := newODoHTestServer(t)
	relay := newODoHRelayTestServer(nil, false, false)
	self := odohHop{host: "relay.example", path: config.DefaultODoHRelayPath}

	tests := []struct {
		name       string
		path       string
		mutate     func(*http.Request)
		want       int
		wantStatus string
	}{
		{"GET", odohRelayPath("a.com"), func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed, odohProxyStatusRequestError},
		{"wrong content type", odohRelayPath("a.com"), func(r *http.Request) { r.Header.Set("Content-Type", "application/dns-message") }, http.StatusUnsupportedMediaType, odohProxyStatusRequestError},
		{"missing targetpath", config.DefaultODoHRelayPath + "?targethost=a.com", nil, http.StatusBadRequest, odohProxyStatusRequestError},
		{"empty body", odohRelayPath("a.com"), func(r *http.Request) { r.Body = http.NoBody }, http.StatusBadRequest, odohProxyStatusRequestError},
		{"loop: target is this relay", odohRelayPath(self.host), func(r *http.Request) { r.Host = self.host }, http.StatusLoopDetected, odohProxyStatusRequestError},
		{"loop: next relay is this relay", odohRelayPath("a.com", self, odohHop{host: "b.com", path: "/proxy"}), func(r *http.Request) { r.Host = self.host }, http.StatusLoopDetected, odohProxyStatusRequestError},
		{"too many subsequent nodes", odohRelayPath("a.com", odohHop{host: "b.com", path: "/proxy"}, odohHop{host: "c.com", path: "/proxy"}, odohHop{host: "d.com", path: "/proxy"}), nil, http.StatusBadRequest, odohProxyStatusRequestError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := odohSealedRequest(t, nil, kp, tc.path)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			relay.serveODoHRelay(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
			if ps := w.Header().Get("Proxy-Status"); ps != tc.wantStatus {
				t.Fatalf("proxy-status = %q, want %q", ps, tc.wantStatus)
			}
		})
	}
}

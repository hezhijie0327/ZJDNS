package odoh

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/odoh"
	transportpkg "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	zdnsutil "zjdns/internal/dnsutil"
)

// odohTargetStub is a minimal ODoH target for client tests: publishes
// /.well-known/odohconfigs and answers /dns-query by decrypting and echoing
// a reply built from key+ring.  The 401s counter simulates key rotation.
type odohTargetStub struct {
	kp   *odoh.KeyPair
	ring *odoh.KeyRing
	// rot + newKeyLoaded reject queries sealed under a pre-rotation key
	// with 401 — pinning the client's refetch-and-retry path.
	rot          atomic.Bool
	rejected     atomic.Int32
	newKeyLoaded atomic.Bool
}

// etlsMark and tlcpMark distinguish the hop each builder produced: the
// swap assertion reads the marker client out of the endpoint's hop.
var (
	etlsMark = &http.Client{}
	tlcpMark = &http.Client{}
)

func newODoHTargetStub(t *testing.T) *odohTargetStub {
	t.Helper()
	kp, err := odoh.NewKeyPair()
	if err != nil {
		t.Fatalf("NewKeyPair: %v", err)
	}
	return &odohTargetStub{kp: kp, ring: odoh.NewKeyRing(kp)}
}

func (s *odohTargetStub) mux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(config.DefaultODoHConfigsPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(s.kp.Configs())
	})
	mux.HandleFunc(config.DefaultODoHTargetPath, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		msg, err := odoh.ParseMessage(raw)
		if err != nil {
			http.Error(w, "parse message: "+err.Error(), http.StatusBadRequest)
			return
		}
		if s.rot.Load() && s.newKeyLoaded.Load() {
			if _, _, err := odoh.OpenQuery(msg, s.ring); err != nil {
				// Encrypted under the OLD cached key — reject with 401 so
				// the client refetches the rotated config.
				s.rejected.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		plain, rctx, err := odoh.OpenQuery(msg, s.ring)
		if err != nil {
			http.Error(w, "open query: "+err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		q.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(plain.DNSMessage))), plain.DNSMessage...) //nolint:gosec // G115: RFC 9230 plaintext length is uint16-bounded
		if err := q.Unpack(); err != nil {
			http.Error(w, "unpack query: "+err.Error(), http.StatusBadRequest)
			return
		}
		resp := new(dns.Msg)
		zdnsutil.SetReply(resp, q)
		if err := resp.Pack(); err != nil {
			http.Error(w, "pack reply: "+err.Error(), http.StatusInternalServerError)
			return
		}
		rmsg, err := rctx.SealResponse(resp.Data[dns.MsgPrefixSize:])
		if err != nil {
			http.Error(w, "seal response: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", config.MimeTypeODoH)
		_, _ = w.Write(rmsg.Marshal())
	})
	return mux
}

// rotate publishes a fresh key pair and marks the stub to 401 old-key
// queries until the client refetches.
func (s *odohTargetStub) rotate(t *testing.T) {
	t.Helper()
	kp, err := odoh.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	s.kp = kp
	s.ring = odoh.NewKeyRing(kp)
	s.rot.Store(true)
}

func etlsHopBuilder(*Endpoint) Hop {
	return Hop{NewClient: func(_, _ string) *http.Client { return etlsMark }}
}

func tlcpHopBuilder(*Endpoint) Hop {
	return Hop{NewClient: func(_, _ string) *http.Client { return tlcpMark }}
}

func newODoHTestClient(t *testing.T) *Client {
	t.Helper()
	// Record-layer-free builders wired straight from the stdlib and
	// quic-go: TLS hops ride a standard http.Transport honoring the
	// upstream's SkipTLSVerify (the in-process stubs serve self-signed
	// certificates), HTTP/3 hops ride a quic-go http3.Transport.  The
	// production wiring injects the tls client's builders instead.
	return New(Config{
		HopFor: func(server *config.UpstreamServer) HopBuilder {
			if server.Protocol == config.ProtoODoH3 {
				//nolint:gosec // G402: tests dial in-process httptest/QUIC stubs serving self-signed certificates
				h3t := &http3.Transport{
					TLSClientConfig: &stdtls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: see above
				}
				client := &http.Client{Timeout: 10 * time.Second, Transport: h3t}
				return func(*Endpoint) Hop {
					return Hop{NewClient: func(_, _ string) *http.Client { return client }}
				}
			}
			tr := &http.Transport{
				ForceAttemptHTTP2: true,
				//nolint:gosec // G402: tests dial in-process httptest stubs; the flag follows the operator's own setting
				TLSClientConfig: &stdtls.Config{InsecureSkipVerify: server.SkipTLSVerify},
			}
			return func(*Endpoint) Hop {
				return Hop{NewClient: func(_, _ string) *http.Client {
					// No redirects — the real factories never follow them
					// (a relayed query must not re-send to an unnamed host).
					return &http.Client{Timeout: 10 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				}}
			}
		},
	})
}

// TestExecuteODoHRoundTrip pins the full client path: config discovery,
// HPKE seal → POST → open, and a reply with the question echoed.
func TestExecuteODoHRoundTrip(t *testing.T) {
	stub := newODoHTargetStub(t)
	srv := httptest.NewTLSServer(stub.mux())
	defer srv.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if !out.Response || len(out.Question) != 1 || out.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected response: response=%v question=%+v", out.Response, out.Question)
	}
	// The ID must survive the round trip untouched (no DoH-style zeroing —
	// the payload is end-to-end encrypted).
	if out.ID != msg.ID {
		t.Fatalf("response id %d, want %d", out.ID, msg.ID)
	}
}

// TestExecuteODoHViaRelayTemplate pins relay-template expansion: the client
// POSTs to the relay with targethost/targetpath filled in, and the relayed
// answer still opens client-side.
func TestExecuteODoHViaRelayTemplate(t *testing.T) {
	stub := newODoHTargetStub(t)
	target := httptest.NewTLSServer(stub.mux())
	defer target.Close()

	var relayed atomic.Int32
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxy" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.URL.Query().Get("targethost"); got != strings.TrimPrefix(target.URL, "https://") {
			t.Errorf("targethost = %q, want %q", got, strings.TrimPrefix(target.URL, "https://"))
		}
		if got := r.URL.Query().Get("targetpath"); got != "/dns-query" {
			t.Errorf("targetpath = %q", got)
		}
		relayed.Add(1)
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.URL+"/dns-query", r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		req.Header.Set("Content-Type", config.MimeTypeODoH)
		resp, err := target.Client().Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", config.MimeTypeODoH)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer relay.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       target.URL + "/dns-query",
		Relay:         relay.URL + "/proxy{?targethost,targetpath}",
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("Execute via relay: %v", err)
	}
	if !out.Response {
		t.Fatal("relayed response missing")
	}
	if relayed.Load() != 1 {
		t.Fatalf("relay forwarded %d times, want 1", relayed.Load())
	}
}

// TestExecuteODoHRefetchOn401 pins the rotated-key recovery: a 401 must
// trigger a config refetch and one fresh-sealed retry, not a hard failure.
func TestExecuteODoHRefetchOn401(t *testing.T) {
	stub := newODoHTargetStub(t)
	srv := httptest.NewTLSServer(stub.mux())
	defer srv.Close()

	c := newODoHTestClient(t)
	server := &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
	}

	// Prime the config cache with the original key.
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if _, err := c.Execute(context.Background(), msg, server); err != nil {
		t.Fatalf("initial Execute: %v", err)
	}

	// Rotate the target key: the cached config is now stale.
	stub.rotate(t)
	stub.newKeyLoaded.Store(true)

	out, err := c.Execute(context.Background(), msg, server)
	if err != nil {
		t.Fatalf("Execute after rotation: %v", err)
	}
	if !out.Response {
		t.Fatal("post-rotation response missing")
	}
	if n := stub.rejected.Load(); n != 1 {
		t.Fatalf("target rejected %d queries, want exactly 1 before refetch", n)
	}
}

// TestExecuteODoHRejectsRedirect pins the no-redirect policy on the ODoH
// path: following would re-send the (encrypted) query to an arbitrary host.
func TestExecuteODoHRejectsRedirect(t *testing.T) {
	var followed atomic.Int32
	landing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		followed.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer landing.Close()

	stub := newODoHTargetStub(t)
	mux := http.NewServeMux()
	mux.HandleFunc(config.DefaultODoHConfigsPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(stub.kp.Configs())
	})
	mux.HandleFunc(config.DefaultODoHTargetPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", landing.URL+"/dns-query")
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	_, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
	})
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("Execute error = %v, want the unfollowed HTTP 302 status", err)
	}
	if n := followed.Load(); n != 0 {
		t.Fatalf("redirect was followed: landing server hit %d time(s)", n)
	}
}

// TestODoHEndpointVerificationNames pins which name each ODoH hop verifies:
// server_name names the target alone, and a relay is verified as its own
// hostname — never as the target.
func TestODoHEndpointVerificationNames(t *testing.T) {
	c := newODoHTestClient(t)
	tests := []struct {
		name, serverName, relay string
		wantName, wantPost      string
		wantPostHost            string
	}{
		{"relay and server_name", "target.test", "https://relay.test/proxy{?targethost,targetpath}", "target.test", "relay.test", "relay.test:443"},
		{"relay without server_name", "", "https://relay.test:8443/proxy{?targethost,targetpath}", "target.test", "relay.test", "relay.test:8443"},
		{"path-form relay template", "target.test", "https://relay.test/{targethost}/{targetpath}", "target.test", "relay.test", "relay.test:443"},
		{"direct", "target.test", "", "target.test", "target.test", "target.test:443"},
		{"direct without server_name", "", "", "target.test", "target.test", "target.test:443"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := &config.UpstreamServer{
				Address:    "https://target.test/dns-query",
				ServerName: tc.serverName,
				Relay:      tc.relay,
			}
			ep, err := c.EndpointFor(srv, c.transportFor(srv))
			if err != nil {
				t.Fatalf("odohEndpointFor: %v", err)
			}
			if ep.name != tc.wantName || ep.postName != tc.wantPost || ep.postURL.Host != tc.wantPostHost {
				t.Fatalf("target verifies as %q, POST hop is %s verified as %q; want %q, %s, %q",
					ep.name, ep.postURL.Host, ep.postName, tc.wantName, tc.wantPostHost, tc.wantPost)
			}
		})
	}
}

// TestValidateODoHRelayTemplate pins the RFC 9230 §4.1 structural check:
// the template MUST contain targethost and targetpath exactly once, MUST NOT
// contain any other variables, and the variables MUST be within the path or
// query components ("Clients MUST ignore configurations that do not
// conform").
func TestValidateODoHRelayTemplate(t *testing.T) {
	valid := []string{
		"https://relay.test/proxy{?targethost,targetpath}",
		"https://relay.test:8443/p{?targethost,targetpath}",
		"https://relay.test/{targethost}/{targetpath}",
	}
	for _, tmpl := range valid {
		if err := validateODoHRelayTemplate(tmpl); err != nil {
			t.Errorf("validateODoHRelayTemplate(%q) = %v, want nil", tmpl, err)
		}
	}
	rejected := []struct{ tmpl, wantErr string }{
		{"https://relay.test/proxy{?targethost}", "targethost and targetpath"},     // targetpath missing
		{"https://relay.test/{targethost}/{targetpath}{?targethost}", "duplicate"}, // variable twice
		{"https://relay.test/p{?targethost,targethost}", "duplicate"},              // duplicated in one group
		{"https://r{?targethost,targetpath}.test/p", "authority"},                  // group in authority
		{"https://relay.test/p{?targethost}#f{targetpath}", "fragment"},            // group in fragment
		{"https://relay.test/p{?targethost,targetpath}{?targetpath}", "multiple query-form groups"},
		{"https://relay.test/{targethost,targetpath}", "single variable"},              // multi-var path group
		{"https://relay.test/p{?targethost,targetpath,other}", "unsupported variable"}, // unknown variable
		{"https://relay.test/p{?targethost,}", "unsupported variable"},                 // empty variable
		{"https://relay.test/p{?targethost,targetpath", "unclosed"},                    // unclosed group
	}
	for _, tc := range rejected {
		err := validateODoHRelayTemplate(tc.tmpl)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("validateODoHRelayTemplate(%q) = %v, want error %q", tc.tmpl, err, tc.wantErr)
		}
	}
}

// TestExpandODoHRelayCanonicalForms pins the two canonical RFC 9230 §4.1
// template forms: RFC 6570 Level 3 expansion substitutes the VARIABLE
// VALUES (§3.2.1 simple string expansion pct-encodes reserved characters in
// the path form — targetpath's leading slash becomes %2F; §3.2.7 form-style
// query expansion in the query form).
func TestExpandODoHRelayCanonicalForms(t *testing.T) {
	target := &url.URL{Scheme: "https", Host: "target.example", Path: "/dns-query"}
	tests := []struct{ tmpl, want string }{
		{
			"https://relay.test/proxy{?targethost,targetpath}",
			"https://relay.test:443/proxy?targethost=target.example&targetpath=%2Fdns-query",
		},
		{
			"https://relay.test/{targethost}/{targetpath}",
			"https://relay.test:443/target.example/%2Fdns-query",
		},
	}
	for _, tc := range tests {
		got, err := expandODoHRelay(tc.tmpl, target)
		if err != nil {
			t.Fatalf("expandODoHRelay(%q): %v", tc.tmpl, err)
		}
		if got.String() != tc.want {
			t.Fatalf("expandODoHRelay(%q) = %q, want %q", tc.tmpl, got.String(), tc.want)
		}
	}
}

// TestExecuteODoHWithHopNames pins the names a pluggable transport receives
// per hop — the TLCP and HTTP/3 transports verify the peer with them.  The
// relay hop used to inherit server_name, so a relay with a certificate of its
// own could never pass verification.
func TestExecuteODoHWithHopNames(t *testing.T) {
	stub := newODoHTargetStub(t)
	target := httptest.NewTLSServer(stub.mux())
	t.Cleanup(target.Close)
	targetHost := strings.TrimPrefix(target.URL, "https://")
	relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target.URL+"/dns-query", r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		req.Header.Set("Content-Type", config.MimeTypeODoH)
		resp, err := target.Client().Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", config.MimeTypeODoH)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(relay.Close)
	relayHost := strings.TrimPrefix(relay.URL, "https://")
	relayName, _, err := net.SplitHostPort(relayHost)
	if err != nil {
		t.Fatal(err)
	}

	var hops []string
	newClient := func(host, name string) *http.Client {
		hops = append(hops, host+" as "+name)
		switch host {
		case targetHost:
			return target.Client()
		case relayHost:
			return relay.Client()
		}
		t.Errorf("unexpected hop %q", host)
		return relay.Client()
	}

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.ExecuteWith(context.Background(), msg, &config.UpstreamServer{
		Address:    target.URL + "/dns-query",
		ServerName: "target.test",
		Relay:      relay.URL + "/proxy{?targethost,targetpath}",
	}, newClient)
	if err != nil {
		t.Fatalf("ExecuteODoHWith via relay: %v", err)
	}
	if !out.Response {
		t.Fatal("relayed response missing")
	}
	want := []string{targetHost + " as target.test", relayHost + " as " + relayName}
	if strings.Join(hops, ", ") != strings.Join(want, ", ") {
		t.Fatalf("hops = %q, want %q", hops, want)
	}
}

// TestDecodeODoHResponseContentType pins the strict RFC 9230 §4.3 client
// media-type gate: an answer is opened only when its Content-Type names the
// ODoH media type — case and parameters tolerated, suffix extensions
// rejected (the old prefix match accepted those).
func TestDecodeODoHResponseContentType(t *testing.T) {
	kp, err := odoh.NewKeyPair()
	if err != nil {
		t.Fatalf("NewKeyPair: %v", err)
	}
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := query.Pack(); err != nil {
		t.Fatal(err)
	}
	qmsg, qctx, err := odoh.SealQuery(query.Data[dns.MsgPrefixSize:], kp.Config())
	if err != nil {
		t.Fatalf("SealQuery: %v", err)
	}
	_, rctx, err := odoh.OpenQuery(qmsg, odoh.NewKeyRing(kp))
	if err != nil {
		t.Fatalf("OpenQuery: %v", err)
	}
	reply := new(dns.Msg)
	zdnsutil.SetReply(reply, query)
	if err := reply.Pack(); err != nil {
		t.Fatal(err)
	}
	rmsg, err := rctx.SealResponse(reply.Data[dns.MsgPrefixSize:])
	if err != nil {
		t.Fatalf("SealResponse: %v", err)
	}

	c := newODoHTestClient(t)
	build := func(ct string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{ct}},
			Body:       io.NopCloser(bytes.NewReader(rmsg.Marshal())),
		}
	}
	for _, ct := range []string{
		config.MimeTypeODoH,
		"APPLICATION/OBLIVIOUS-DNS-MESSAGE",
		config.MimeTypeODoH + "; charset=x",
	} {
		if _, err := c.decodeODoHResponse(qctx, build(ct)); err != nil {
			t.Errorf("decodeODoHResponse(%q) = %v, want success", ct, err)
		}
	}
	for _, ct := range []string{config.MimeTypeODoH + "X", dnshttp.MimeType, ""} {
		if _, err := c.decodeODoHResponse(qctx, build(ct)); err == nil || !strings.Contains(err.Error(), "content-type") {
			t.Errorf("decodeODoHResponse(%q) = %v, want content-type error", ct, err)
		}
	}
}

// newODoHH3Server serves h over HTTP/3 on a loopback port, with the test
// certificate httptest issues for 127.0.0.1.
func newODoHH3Server(t *testing.T, h http.Handler) string {
	t.Helper()
	certSrc := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSrc.Close)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: pc}
	listener, err := transport.ListenEarly(&stdtls.Config{
		Certificates: certSrc.TLS.Certificates,
		NextProtos:   config.NextProtoDOH3,
	}, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		_ = transport.Close()
		_ = pc.Close()
		t.Fatal(err)
	}
	// One ServeQUICConn per accepted connection — the same shape as the
	// server's handleHTTP3Connections.
	srv := &http3.Server{Handler: h}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
		_ = transport.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

// TestExecuteODoH3RoundTrip pins ODoH over QUIC in-process: config
// discovery and the sealed POST both ride HTTP/3 to an in-process DoH3
// server.
func TestExecuteODoH3RoundTrip(t *testing.T) {
	stub := newODoHTargetStub(t)
	addr := newODoHH3Server(t, stub.mux())

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	// ExecuteODoH dispatches the hop transport by the upstream's protocol —
	// ProtoODoH3 rides HTTP/3.
	out, err := c.Execute(context.Background(), msg, &config.UpstreamServer{
		Address:       "https://" + addr + "/dns-query",
		Protocol:      config.ProtoODoH3,
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("ExecuteODoH (odoh3): %v", err)
	}
	if !out.Response || len(out.Question) != 1 || out.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected response: response=%v question=%+v", out.Response, out.Question)
	}
	if out.ID != msg.ID {
		t.Fatalf("response id %d, want %d", out.ID, msg.ID)
	}
}

// TestExecuteODoHTLCPMissingHopErrors: an odoh-tlcp upstream whose wiring
// never published the TLCP hop provider must fail the exchange with an
// error — a nil NewClient previously reached a nil func call and panicked
// every query on that line.
func TestExecuteODoHTLCPMissingHopErrors(t *testing.T) {
	stub := newODoHTargetStub(t)
	srv := httptest.NewTLSServer(stub.mux())
	t.Cleanup(srv.Close)

	lt := lineTransport{c: newODoHTestClient(t), line: config.ProtoODoHTLCP, deps: &transportpkg.Deps{}}
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	resp, err := lt.Exchange(context.Background(), &transportpkg.Query{
		Msg:    msg,
		Server: &config.UpstreamServer{Address: srv.URL, Protocol: config.ProtoODoHTLCP, SkipTLSVerify: true},
	})
	if err == nil {
		t.Fatalf("Execute = %v, want a TLCP-hop-not-wired error", resp)
	}
	if !strings.Contains(err.Error(), "TLCP hop") {
		t.Fatalf("err = %v, want it to name the missing TLCP hop", err)
	}
}

// TestEndpointHopSwapsWithTransportFamily pins the hop-kind fix: the
// endpoint cache is keyed by *UpstreamServer alone, and WarmUp builds the
// eTLS builder's hop for every family — without rekinding, the odoh-tlcp
// line's ExecuteWith builder is dropped and its queries silently POST
// through eTLS.
func TestEndpointHopSwapsWithTransportFamily(t *testing.T) {
	c := New(Config{})
	srv := &config.UpstreamServer{
		Address:  "https://odoh.example.com/dns-query",
		Protocol: config.ProtoODoHTLCP,
	}

	ep, err := c.endpointFor(srv, etlsHopBuilder, "etls")
	if err != nil {
		t.Fatal(err)
	}
	if ep.hopKind != "etls" {
		t.Fatalf("constructed endpoint hopKind = %q, want etls", ep.hopKind)
	}
	if got := ep.hop.NewClient("", ""); got != etlsMark {
		t.Fatalf("constructed endpoint rides the wrong hop builder")
	}

	// Same family again — the cached hop must be kept (no churn).
	if ep2, err := c.endpointFor(srv, etlsHopBuilder, "etls"); err != nil {
		t.Fatal(err)
	} else if ep2 != ep {
		t.Fatal("endpoint cache must reuse the entry")
	}

	// The TLCP line arrives: the cached eTLS hop must be rebuilt from the
	// caller's builder.
	ep3, err := c.endpointFor(srv, tlcpHopBuilder, "tlcp")
	if err != nil {
		t.Fatal(err)
	}
	if ep3 != ep {
		t.Fatal("endpoint cache must reuse the entry across families")
	}
	if ep3.hopKind != "tlcp" {
		t.Fatalf("cached endpoint hopKind = %q, want tlcp", ep3.hopKind)
	}
	if got := ep3.hop.NewClient("", ""); got != tlcpMark {
		t.Fatal("odoh-tlcp endpoint still rides the eTLS hop")
	}

	// And back: a family match keeps the rebuilt hop.
	if ep4, err := c.endpointFor(srv, tlcpHopBuilder, "tlcp"); err != nil {
		t.Fatal(err)
	} else if got := ep4.hop.NewClient("", ""); got != tlcpMark {
		t.Fatal("family-matching call rebuilt the hop")
	}
}

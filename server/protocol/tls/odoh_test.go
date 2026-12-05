package tls

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	zdnsutil "zjdns/internal/dnsutil"
)

// odohEchoHandler is the pipeline stub: echoes every query as a NOERROR
// reply (same shape as ipCaptureHandler in https_test.go).
type odohEchoHandler struct{}

func (h *odohEchoHandler) ServeDNS(req *dns.Msg, _ edns.RequestMeta) *dns.Msg {
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

// newODoHTestServer builds a listener Server with a target key ring, the
// published configs, and a relay client trusting the given test server (for
// relay-handler tests).
func newODoHTestServer(t *testing.T, relayClient *http.Client) (*Server, *odoh.KeyPair) {
	t.Helper()
	kp, err := odoh.NewKeyPair()
	if err != nil {
		t.Fatalf("NewKeyPair: %v", err)
	}
	return &Server{
		cfg:             &Config{},
		handler:         &odohEchoHandler{},
		odohMode:        config.ODoHModeDual,
		odohQueryPath:   config.DefaultODoHQueryPath,
		odohKeys:        odoh.NewKeyRing(kp),
		odohConfigs:     kp.Configs(),
		odohRelayClient: relayClient,
	}, kp
}

// odohSealedRequest builds a POST request carrying an oDoH-sealed query.
func odohSealedRequest(t *testing.T, s *Server, kp *odoh.KeyPair, path string) (*http.Request, *odoh.QueryContext) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	qmsg, qctx, err := odoh.SealQuery(q.Data[dns.MsgPrefixSize:], kp.Config())
	if err != nil {
		t.Fatalf("SealQuery: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(qmsg.Marshal()))
	r.Header.Set("Content-Type", config.MimeTypeODOH)
	return r, qctx
}

// TestServeODoHQueryRoundTrip pins the target handler: a sealed POST is
// decrypted, resolved through the handler chain, and the encrypted answer
// opens to a reply echoing the question.
func TestServeODoHQueryRoundTrip(t *testing.T) {
	s, kp := newODoHTestServer(t, nil)
	r, qctx := odohSealedRequest(t, s, kp, config.DefaultODoHQueryPath)
	w := httptest.NewRecorder()
	s.serveODoH(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
		t.Fatalf("content type = %q", ct)
	}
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

// TestServeODoHQueryRejects pins the RFC 9230 §4.1/§8 envelope checks:
// unknown key_id → 401, wrong content type → 415, GET → 405, garbage body →
// 400.
func TestServeODoHQueryRejects(t *testing.T) {
	s, _ := newODoHTestServer(t, nil)

	// Sealed under a DIFFERENT key: unknown key_id → 401.
	other, err := odoh.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	qmsg, _, err := odoh.SealQuery(q.Data[dns.MsgPrefixSize:], other.Config())
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	unsealed := httptest.NewRequest(http.MethodPost, config.DefaultODoHQueryPath, bytes.NewReader(qmsg.Marshal()))
	unsealed.Header.Set("Content-Type", config.MimeTypeODOH)
	s.serveODoH(w, unsealed)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key status = %d, want 401", w.Code)
	}

	// Wrong content type → 415.
	w = httptest.NewRecorder()
	badCT := httptest.NewRequest(http.MethodPost, config.DefaultODoHQueryPath, strings.NewReader("x"))
	badCT.Header.Set("Content-Type", "application/dns-message")
	s.serveODoH(w, badCT)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status = %d, want 415", w.Code)
	}

	// GET → 405.
	w = httptest.NewRecorder()
	s.serveODoH(w, httptest.NewRequest(http.MethodGet, config.DefaultODoHQueryPath, http.NoBody))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", w.Code)
	}

	// Unparseable envelope → 400.
	w = httptest.NewRecorder()
	badBody := httptest.NewRequest(http.MethodPost, config.DefaultODoHQueryPath, strings.NewReader("not-an-odoh-message"))
	badBody.Header.Set("Content-Type", config.MimeTypeODOH)
	s.serveODoH(w, badBody)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("garbage body status = %d, want 400", w.Code)
	}
}

// TestServeODoHConfigs pins the discovery endpoint: the published blob
// parses back to the same key config.
func TestServeODoHConfigs(t *testing.T) {
	s, kp := newODoHTestServer(t, nil)
	w := httptest.NewRecorder()
	s.serveODoH(w, httptest.NewRequest(http.MethodGet, config.DefaultODoHConfigPath, http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	parsed, err := odoh.ParseConfigs(w.Body.Bytes())
	if err != nil {
		t.Fatalf("parse served configs: %v", err)
	}
	if len(parsed) != 1 || !bytes.Equal(parsed[0].Contents.PublicKey, kp.Config().PublicKey) {
		t.Fatal("served configs mismatch")
	}
}

// TestServeODoHRelay pins the relay handler end-to-end against a real
// (httptest TLS) target: query params → forwarded POST → streamed answer;
// plus the malformed-routing rejections.
func TestServeODoHRelay(t *testing.T) {
	s, kp := newODoHTestServer(t, nil)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveODoH(w, r)
	}))
	defer target.Close()

	relay, _ := newODoHTestServer(t, target.Client())
	relay.odohKeys = nil // relay-only listener: no target keys
	relay.odohConfigs = nil

	targetHost := strings.TrimPrefix(target.URL, "https://")
	r, qctx := odohSealedRequest(t, s, kp, "/proxy?targethost="+targetHost+"&targetpath=/dns-query")
	w := httptest.NewRecorder()
	relay.serveODoH(w, r)

	if w.Code != http.StatusOK {
		t.Fatalf("relay status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
		t.Fatalf("relay content type = %q", ct)
	}
	rmsg, err := odoh.ParseMessage(w.Body.Bytes())
	if err != nil {
		t.Fatalf("relay parse response: %v", err)
	}
	if _, err := qctx.OpenResponse(rmsg); err != nil {
		t.Fatalf("relay open response: %v", err)
	}

	// Invalid targethost → 400.
	w = httptest.NewRecorder()
	bad, _ := odohSealedRequest(t, s, kp, "/proxy?targethost=n0t_v4lid!&targetpath=/dns-query")
	relay.serveODoH(w, bad)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad targethost status = %d, want 400", w.Code)
	}

	// Path traversal → 400.
	w = httptest.NewRecorder()
	trav, _ := odohSealedRequest(t, s, kp, "/proxy?targethost="+targetHost+"&targetpath=/a/../b")
	relay.serveODoH(w, trav)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("traversal targetpath status = %d, want 400", w.Code)
	}
}

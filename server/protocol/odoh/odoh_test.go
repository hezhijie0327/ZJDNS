package odoh

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	odohcrypto "zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
	zdnsutil "zjdns/internal/dnsutil"
)

// odohEchoHandler is the pipeline stub: echoes every query as a NOERROR
// reply (same shape as ipCaptureHandler in https_test.go).
type odohEchoHandler struct{}

func (h *odohEchoHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

// newODoHTestServer builds a Service with a target key ring, the published
// configs, and a dual-mode TLS family.
func newODoHTestServer(t *testing.T) (*Service, *odohcrypto.KeyPair) {
	t.Helper()
	kp, err := odohcrypto.NewKeyPair()
	if err != nil {
		t.Fatalf("NewKeyPair: %v", err)
	}
	return &Service{
		handler: &odohEchoHandler{},
		keys:    odohcrypto.NewKeyRing(kp),
		configs: kp.Configs(),
		dohFamily: &familyState{
			proto:       config.ProtoODOH,
			name:        "odoh",
			mode:        config.ODoHModeDual,
			targetPath:  config.DefaultODoHTargetPath,
			relayPath:   config.DefaultODoHRelayPath,
			configsPath: config.DefaultODoHConfigsPath,
		},
	}, kp
}

// odohSealedRequest builds a POST request carrying an oDoH-sealed query.
func odohSealedRequest(t *testing.T, s *Service, kp *odohcrypto.KeyPair, path string) (*http.Request, *odohcrypto.QueryContext) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	qmsg, qctx, err := odohcrypto.SealQuery(q.Data[dns.MsgPrefixSize:], kp.Config())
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
	s, kp := newODoHTestServer(t)
	r, qctx := odohSealedRequest(t, s, kp, config.DefaultODoHTargetPath)
	w := httptest.NewRecorder()
	s.dispatch(w, r, s.dohFamily)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
		t.Fatalf("content type = %q", ct)
	}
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

// TestServeODoHQueryRejects pins the RFC 9230 §4.1/§8 envelope checks:
// unknown key_id → 401, wrong content type → 415, GET → 405, garbage body →
// 400.
func TestServeODoHQueryRejects(t *testing.T) {
	s, _ := newODoHTestServer(t)

	// Sealed under a DIFFERENT key: unknown key_id → 401.
	other, err := odohcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	qmsg, _, err := odohcrypto.SealQuery(q.Data[dns.MsgPrefixSize:], other.Config())
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	unsealed := httptest.NewRequest(http.MethodPost, config.DefaultODoHTargetPath, bytes.NewReader(qmsg.Marshal()))
	unsealed.Header.Set("Content-Type", config.MimeTypeODOH)
	s.dispatch(w, unsealed, s.dohFamily)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key status = %d, want 401", w.Code)
	}

	// Wrong content type → 415.
	w = httptest.NewRecorder()
	badCT := httptest.NewRequest(http.MethodPost, config.DefaultODoHTargetPath, strings.NewReader("x"))
	badCT.Header.Set("Content-Type", dnshttp.MimeType)
	s.dispatch(w, badCT, s.dohFamily)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong content type status = %d, want 415", w.Code)
	}

	// GET → 405.
	w = httptest.NewRecorder()
	s.dispatch(w, httptest.NewRequest(http.MethodGet, config.DefaultODoHTargetPath, http.NoBody), s.dohFamily)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", w.Code)
	}

	// Unparseable envelope → 400.
	w = httptest.NewRecorder()
	badBody := httptest.NewRequest(http.MethodPost, config.DefaultODoHTargetPath, strings.NewReader("not-an-odoh-message"))
	badBody.Header.Set("Content-Type", config.MimeTypeODOH)
	s.dispatch(w, badBody, s.dohFamily)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("garbage body status = %d, want 400", w.Code)
	}
}

// TestServeODoHQueryContentType pins the strict RFC 9230 §4.1 target media
// type check: case and parameters are tolerated, suffix extensions and other
// media types are rejected with 415.
func TestServeODoHQueryContentType(t *testing.T) {
	tests := []struct {
		contentType string
		wantCode    int
	}{
		{config.MimeTypeODOH, http.StatusOK},
		{"APPLICATION/OBLIVIOUS-DNS-MESSAGE", http.StatusOK},
		{config.MimeTypeODOH + "; charset=x", http.StatusOK},
		{config.MimeTypeODOH + "X", http.StatusUnsupportedMediaType},
		{dnshttp.MimeType, http.StatusUnsupportedMediaType},
		{"", http.StatusUnsupportedMediaType},
	}
	for _, tc := range tests {
		t.Run(tc.contentType, func(t *testing.T) {
			s, kp := newODoHTestServer(t)
			r, _ := odohSealedRequest(t, s, kp, config.DefaultODoHTargetPath)
			r.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			s.dispatch(w, r, s.dohFamily)
			if w.Code != tc.wantCode {
				t.Fatalf("content type %q: status = %d, want %d", tc.contentType, w.Code, tc.wantCode)
			}
		})
	}
}

// TestInitODoHKeyRotation pins the RFC 9230 §5 rotation semantics after the
// wiring resolves key_rotation_period: a non-zero period (the new 24h
// default included) starts a rotator, rotation-off keeps the static key ring.
func TestInitODoHKeyRotation(t *testing.T) {
	on, err := New(nil, nil, &Config{TLS: Family{Port: "443", Mode: config.ODoHModeTarget}, RotatePeriod: config.DefaultODoHKeyRotation})
	if err != nil {
		t.Fatalf("New(default period): %v", err)
	}
	if on.rotator == nil {
		t.Fatal("the default 24h period must start a key rotator")
	}

	off, err := New(nil, nil, &Config{TLS: Family{Port: "443", Mode: config.ODoHModeTarget}})
	if err != nil {
		t.Fatalf("New(off): %v", err)
	}
	if off.rotator != nil || off.keys == nil {
		t.Fatal("rotation off must keep the static key ring without a rotator")
	}
}

// TestServeODoHConfigs pins the discovery endpoint: the published blob
// parses back to the same key config.
func TestServeODoHConfigs(t *testing.T) {
	s, kp := newODoHTestServer(t)
	w := httptest.NewRecorder()
	s.dispatch(w, httptest.NewRequest(http.MethodGet, config.DefaultODoHConfigsPath, http.NoBody), s.dohFamily)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	parsed, err := odohcrypto.ParseConfigs(w.Body.Bytes())
	if err != nil {
		t.Fatalf("parse served configs: %v", err)
	}
	if len(parsed) != 1 || !bytes.Equal(parsed[0].Contents.PublicKey, kp.Config().PublicKey) {
		t.Fatal("served configs mismatch")
	}
}

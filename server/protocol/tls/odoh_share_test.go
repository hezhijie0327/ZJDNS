package tls

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/odoh"
	odohsvc "zjdns/server/protocol/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
	"codeberg.org/miekg/dns/dnsutil"
	zdnsutil "zjdns/internal/dnsutil"
)

// odohShareHandler is the pipeline stub: echoes every query as a NOERROR
// reply.
type odohShareHandler struct{}

// odohShareSeed pins the HPKE key so the test can seal against the service's
// published identity (a fixed seed reproduces the same key pair).
const odohShareSeed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func (odohShareHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

// dohWire is a packed query in the two DoH transfer forms: the bare wire for
// POST and its base64url for GET.
func dohWire(t *testing.T) (post []byte, get string) {
	t.Helper()
	q := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	q.ID = 0 // dnshttp GET requires message ID 0 (fork rule)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	post = q.Data[dns.MsgPrefixSize:]
	return post, base64.RawURLEncoding.EncodeToString(post)
}

// newODoHShareService builds an injected service over the pinned seed with
// the given TLS/QUIC family configs.
func newODoHShareService(t *testing.T, tlsFam, quicFam func(*odohsvc.Family) *odohsvc.Family) *odohsvc.Service {
	t.Helper()
	cfg := odohsvc.Config{
		TLS:     odohsvc.Family{Port: "443", Mode: config.ODoHModeDual},
		KeySeed: odohShareSeed,
	}
	if tlsFam != nil {
		cfg.TLS = *tlsFam(&cfg.TLS)
	}
	if quicFam != nil {
		cfg.QUIC = *quicFam(&odohsvc.Family{Port: "443", Mode: config.ODoHModeTarget})
	}
	svc, err := odohsvc.New(odohShareHandler{}, nil, &cfg)
	if err != nil {
		t.Fatalf("odoh.New: %v", err)
	}
	return svc
}

// shareSealedRequest builds a POST request carrying an oDoH-sealed query
// against the pinned key.
func shareSealedRequest(t *testing.T, kp *odoh.KeyPair, path string, h3 bool) (*http.Request, *odoh.QueryContext) {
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
	if h3 {
		r.Proto = "HTTP/3.0"
	}
	return r, qctx
}

// shareOpenRecorded opens the encrypted response body with the query's HPKE
// context and checks it echoes the question.
func shareOpenRecorded(t *testing.T, w *httptest.ResponseRecorder, qctx *odoh.QueryContext) {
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
		t.Fatalf("unpack opened response: %v", err)
	}
	if len(reply.Question) != 1 || reply.Question[0].Header().Name != "example.com." {
		t.Fatalf("opened response question = %v", reply.Question)
	}
}

// shareSealedKeyPair derives the key pair the service publishes for the
// pinned seed.
func shareSealedKeyPair(t *testing.T) *odoh.KeyPair {
	t.Helper()
	seed, err := hex.DecodeString(odohShareSeed)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := odoh.NewKeyPairFromSeed(odoh.DefaultKEMID, odoh.DefaultKDFID, odoh.DefaultAEADID, seed)
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	return kp
}

// TestServeDOHRoutesODOH pins the oDoH families riding the DoH listeners:
// when the odoh (TLS) family rides, the DoH handler serves its oDoH
// endpoints — key config and relay by path, sealed POSTs on the shared
// query path by media type — and leaves every DoH request alone.  The
// odoh3 family serves HTTP/3 requests on the DoH3 listener; without the
// ride nothing is routed.
func TestServeDOHRoutesODOH(t *testing.T) {
	dohPOST, dohGET := dohWire(t)
	kp := shareSealedKeyPair(t)

	serve := func(svc *odohsvc.Service, r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		(&Server{cfg: &Config{ODOH: svc}, handler: odohShareHandler{}}).ServeHTTP(w, r)
		return w
	}

	// Phase 1: the TLS family rides; no QUIC family.
	svc := newODoHShareService(t, func(f *odohsvc.Family) *odohsvc.Family { f.Rides = true; return f }, nil)

	// The shared query path: the media type tells oDoH from DoH.
	r, qctx := shareSealedRequest(t, kp, config.DefaultODoHTargetPath, false)
	w := serve(svc, r)
	if w.Code != http.StatusOK || !odoh.IsMediaType(w.Header().Get("Content-Type"), config.MimeTypeODOH) {
		t.Fatalf("oDoH on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}
	shareOpenRecorded(t, w, qctx)

	doHPOST := httptest.NewRequest(http.MethodPost, config.DefaultODoHTargetPath, bytes.NewReader(dohPOST))
	doHPOST.Header.Set("Content-Type", dnshttp.MimeType)
	w = serve(svc, doHPOST)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != dnshttp.MimeType {
		t.Fatalf("DoH POST on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}
	w = serve(svc, httptest.NewRequest(http.MethodGet, config.DefaultODoHTargetPath+"?dns="+dohGET, http.NoBody))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != dnshttp.MimeType {
		t.Fatalf("DoH GET on the shared path: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}

	// The oDoH-only endpoints ride by path.
	w = serve(svc, httptest.NewRequest(http.MethodGet, config.DefaultODoHConfigsPath, http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("key config on the DoH listener: status %d", w.Code)
	}
	if _, err := odoh.ParseConfigs(w.Body.Bytes()); err != nil {
		t.Fatalf("served configs: %v", err)
	}
	// The relay endpoint answers without reaching the network: a chain that
	// names this listener (the request Host) is a loop.
	relayReq := httptest.NewRequest(http.MethodPost, config.DefaultODoHRelayPath+"?targethost=example.com&targetpath=/", bytes.NewReader([]byte("x")))
	relayReq.Header.Set("Content-Type", config.MimeTypeODOH)
	w = serve(svc, relayReq)
	if w.Code != http.StatusLoopDetected {
		t.Fatalf("relay endpoint on the DoH listener: status %d, want 508", w.Code)
	}

	// HTTP/3 rides only when the QUIC family is configured.
	r, _ = shareSealedRequest(t, kp, config.DefaultODoHTargetPath, true)
	if w = serve(svc, r); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("oDoH over HTTP/3 without the odoh3 family: status %d, want 415 from DoH", w.Code)
	}

	// Phase 2: with the QUIC family the same request is served over DoH3.
	svc = newODoHShareService(t, func(f *odohsvc.Family) *odohsvc.Family { f.Rides = true; return f },
		func(f *odohsvc.Family) *odohsvc.Family { f.Rides = true; return f })
	r, qctx = shareSealedRequest(t, kp, config.DefaultODoHTargetPath, true)
	if w = serve(svc, r); w.Code != http.StatusOK {
		t.Fatalf("oDoH over HTTP/3 on the DoH3 listener: status %d", w.Code)
	}
	shareOpenRecorded(t, w, qctx)

	// Phase 3: a distinct oDoH endpoint is oDoH's alone.
	svc = newODoHShareService(t, func(f *odohsvc.Family) *odohsvc.Family { f.Rides = true; f.TargetPath = "/odoh"; return f }, nil)
	r, qctx = shareSealedRequest(t, kp, "/odoh", false)
	if w = serve(svc, r); w.Code != http.StatusOK {
		t.Fatalf("oDoH on its own endpoint: status %d", w.Code)
	}
	shareOpenRecorded(t, w, qctx)
	r, _ = shareSealedRequest(t, kp, config.DefaultODoHTargetPath, false)
	if w = serve(svc, r); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("oDoH media type on the DoH endpoint: status %d, want 415 from DoH", w.Code)
	}

	// Phase 4: without the ride nothing is routed: oDoH's paths belong to DoH.
	svc = newODoHShareService(t, func(f *odohsvc.Family) *odohsvc.Family { f.TargetPath = "/odoh"; return f }, nil)
	r, _ = shareSealedRequest(t, kp, "/odoh", false)
	if w = serve(svc, r); w.Code != http.StatusNotFound {
		t.Fatalf("oDoH endpoint on a plain DoH listener: status %d, want 404", w.Code)
	}
}

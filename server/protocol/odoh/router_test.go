// Middleware semantics: each family's middleware routes its oDoH requests
// (target by media type on the shared path, relay/configs by path) and
// passes everything else through to the wrapped DoH handler.  These tests
// stand in for the transports with a bare handler — the wiring composes the
// same middlewares around the real DoH, DoH3, and DoH-TLCP handlers.

package odoh

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// dohMarkerHandler is the pipeline stub (echoes every query as a NOERROR
// reply) that also marks every HTTP request reaching the DoH handler —
// anything the middleware passes through.
type dohMarkerHandler struct{ hits int }

// routerTestSeed pins the HPKE key so the test can seal against the
// service's published identity (a fixed seed reproduces the same key pair).
const routerTestSeed = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func (h *dohMarkerHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	h.hits++
	w.Header().Set("X-DOH", "reached")
	w.WriteHeader(http.StatusTeapot)
}

func (h *dohMarkerHandler) ServeDNS(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, req)
	return resp
}

// newRouterTestService builds a dual-mode service over the pinned seed with
// all three families riding, around the given DoH handler.
func newRouterTestService(t *testing.T) (*Service, *odoh.KeyPair, *dohMarkerHandler) {
	t.Helper()
	seed, err := hex.DecodeString(routerTestSeed)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := odoh.NewKeyPairFromSeed(odoh.DefaultKEMID, odoh.DefaultKDFID, odoh.DefaultAEADID, seed)
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	doh := &dohMarkerHandler{}
	svc, err := New(doh, nil, &Config{
		TLS:     Family{Port: "443", Mode: config.ODoHModeDual, ViaDOH: true},
		QUIC:    Family{Port: "443", Mode: config.ODoHModeTarget, ViaDOH: true},
		TLCP:    Family{Port: "443", Mode: config.ODoHModeRelay, ViaDOH: true},
		KeySeed: routerTestSeed,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc, kp, doh
}

// sealedPOST builds an oDoH-sealed POST against the pinned key.
func sealedPOST(t *testing.T, kp *odoh.KeyPair, path string) (*http.Request, *odoh.QueryContext) {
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

// TestMiddlewareRoutesPerFamily pins the family scoping: each middleware
// answers only its family's endpoints and passes everything else — DoH
// traffic included — to the wrapped handler.
func TestMiddlewareRoutesPerFamily(t *testing.T) {
	svc, kp, doh := newRouterTestService(t)

	r, qctx := sealedPOST(t, kp, config.DefaultODoHTargetPath)
	w := httptest.NewRecorder()
	svc.DOHMiddleware()(doh).ServeHTTP(w, r)
	if w.Code != http.StatusOK || !odoh.IsMediaType(w.Header().Get("Content-Type"), config.MimeTypeODOH) {
		t.Fatalf("oDoH POST via the DoH middleware: status %d content-type %q", w.Code, w.Header().Get("Content-Type"))
	}
	if doh.hits != 0 {
		t.Fatal("the oDoH target request must not reach the DoH handler")
	}
	wire, err := odoh.ParseMessage(w.Body.Bytes())
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	plain, err := qctx.OpenResponse(wire)
	if err != nil {
		t.Fatalf("open response: %v", err)
	}
	reply := new(dns.Msg)
	reply.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(plain))), plain...) //nolint:gosec // G115: DNS wire length is uint16-bounded
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack opened response: %v", err)
	}
	if len(reply.Question) != 1 || reply.Question[0].Header().Name != "example.com." {
		t.Fatalf("opened response question = %v", reply.Question)
	}

	// The key-config endpoint rides by path.
	w = httptest.NewRecorder()
	svc.H3Middleware()(doh).ServeHTTP(w, httptest.NewRequest(http.MethodGet, config.DefaultODoHConfigsPath, http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("key config via the H3 middleware: status %d", w.Code)
	}
	if _, err := odoh.ParseConfigs(w.Body.Bytes()); err != nil {
		t.Fatalf("served configs: %v", err)
	}

	// A relay request naming this relay as its own target is a loop — no
	// dial, no DoH traffic.
	relayReq := httptest.NewRequest(http.MethodPost, config.DefaultODoHRelayPath+"?targethost=relay.local&targetpath=/", bytes.NewReader([]byte("x")))
	relayReq.Header.Set("Content-Type", config.MimeTypeODOH)
	relayReq.Host = "relay.local"
	w = httptest.NewRecorder()
	svc.TLCPMiddleware()(doh).ServeHTTP(w, relayReq)
	if w.Code != http.StatusLoopDetected {
		t.Fatalf("relay loop via the TLCP middleware: status %d, want 508", w.Code)
	}

	// Plain DoH traffic passes through every middleware untouched.
	dohGet := httptest.NewRequest(http.MethodGet, config.DefaultODoHTargetPath+"?dns=x", http.NoBody)
	for name, mw := range map[string]func(http.Handler) http.Handler{
		"DOH":  svc.DOHMiddleware(),
		"H3":   svc.H3Middleware(),
		"TLCP": svc.TLCPMiddleware(),
	} {
		before := doh.hits
		w := httptest.NewRecorder()
		mw(doh).ServeHTTP(w, dohGet)
		if w.Code != http.StatusTeapot || w.Header().Get("X-DOH") != "reached" {
			t.Fatalf("%s middleware swallowed a DoH GET: status %d", name, w.Code)
		}
		if doh.hits != before+1 {
			t.Fatalf("%s middleware did not pass the DoH GET through", name)
		}
	}
}

// TestMiddlewareNilWhenOff pins the wiring contract: an inactive family's
// middleware is nil (the wiring skips the wrap), and with no families at
// all every accessor is inert.
func TestMiddlewareNilWhenOff(t *testing.T) {
	// Only the QUIC family on: the DoH and TLCP middlewares are nil.
	svc, err := New(nil, nil, &Config{QUIC: Family{Port: "443", Mode: config.ODoHModeTarget, ViaDOH: true}})
	if err != nil {
		t.Fatalf("New(quic only): %v", err)
	}
	if svc.DOHMiddleware() != nil || svc.TLCPMiddleware() != nil {
		t.Fatal("families that are off must not produce middlewares")
	}
	if svc.H3Middleware() == nil {
		t.Fatal("the on family must produce its middleware")
	}
	if st := svc.TLSStatus(); st.Enabled {
		t.Fatal("the TLS family must report off")
	}

	// The TLS family configured but not riding: no DoH middleware, the
	// standalone handler is mounted instead.
	svc, err = New(nil, nil, &Config{TLS: Family{Port: "8443", Mode: config.ODoHModeTarget}})
	if err != nil {
		t.Fatalf("New(standalone): %v", err)
	}
	if svc.DOHMiddleware() != nil {
		t.Fatal("a non-riding TLS family must not produce a DoH middleware")
	}
	if svc.StandaloneHandler() == nil {
		t.Fatal("a non-riding TLS family must mount the standalone handler")
	}
	if st := svc.TLSStatus(); !st.Enabled || st.ViaDOH {
		t.Fatalf("TLS status = %+v, want enabled without ViaDOH", st)
	}

	// No families at all: everything inert.
	empty, err := New(nil, nil, &Config{})
	if err != nil {
		t.Fatalf("New(empty): %v", err)
	}
	if empty.DOHMiddleware() != nil || empty.H3Middleware() != nil || empty.TLCPMiddleware() != nil || empty.StandaloneHandler() != nil {
		t.Fatal("an empty config must produce no middlewares or handlers")
	}

	// A nil service — the wiring never built one — must report off and
	// produce nothing: every accessor is nil-safe (a *Service typed nil
	// derefs the moment any accessor touches a field).
	var missing *Service
	if missing.DOHMiddleware() != nil || missing.H3Middleware() != nil || missing.TLCPMiddleware() != nil || missing.StandaloneHandler() != nil {
		t.Fatal("a nil service must produce no middlewares or handlers")
	}
	if missing.TLSStatus().Enabled || missing.QUICStatus().Enabled || missing.TLCPStatus().Enabled {
		t.Fatal("a nil service must report every family off")
	}
	if rotator, period := missing.KeyRotation(); rotator != nil || period != 0 {
		t.Fatal("a nil service must report rotation off")
	}
}

package tls

import (
	"context"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	zdnsutil "zjdns/internal/dnsutil"
)

// odohTargetStub is a minimal oDoH target for client tests: publishes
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
	mux.HandleFunc(config.DefaultODoHConfigPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(s.kp.Configs())
	})
	mux.HandleFunc(config.DefaultODoHQueryPath, func(w http.ResponseWriter, r *http.Request) {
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
		w.Header().Set("Content-Type", config.MimeTypeODOH)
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

func newODoHTestClient(t *testing.T) *Client {
	t.Helper()
	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	return New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
}

// TestExecuteODoHRoundTrip pins the full client path: config discovery,
// HPKE seal → POST → open, and a reply with the question echoed.
func TestExecuteODoHRoundTrip(t *testing.T) {
	stub := newODoHTargetStub(t)
	srv := httptest.NewTLSServer(stub.mux())
	defer srv.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.ExecuteODoH(context.Background(), msg, &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("ExecuteODoH: %v", err)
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
		req.Header.Set("Content-Type", config.MimeTypeODOH)
		resp, err := target.Client().Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		w.Header().Set("Content-Type", config.MimeTypeODOH)
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer relay.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	out, err := c.ExecuteODoH(context.Background(), msg, &config.UpstreamServer{
		Address:       target.URL + "/dns-query",
		Relay:         relay.URL + "/proxy{?targethost,targetpath}",
		SkipTLSVerify: true,
	})
	if err != nil {
		t.Fatalf("ExecuteODoH via relay: %v", err)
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
	if _, err := c.ExecuteODoH(context.Background(), msg, server); err != nil {
		t.Fatalf("initial ExecuteODoH: %v", err)
	}

	// Rotate the target key: the cached config is now stale.
	stub.rotate(t)
	stub.newKeyLoaded.Store(true)

	out, err := c.ExecuteODoH(context.Background(), msg, server)
	if err != nil {
		t.Fatalf("ExecuteODoH after rotation: %v", err)
	}
	if !out.Response {
		t.Fatal("post-rotation response missing")
	}
	if n := stub.rejected.Load(); n != 1 {
		t.Fatalf("target rejected %d queries, want exactly 1 before refetch", n)
	}
}

// TestExecuteODoHRejectsRedirect pins the no-redirect policy on the oDoH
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
	mux.HandleFunc(config.DefaultODoHConfigPath, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(stub.kp.Configs())
	})
	mux.HandleFunc(config.DefaultODoHQueryPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", landing.URL+"/dns-query")
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := newODoHTestClient(t)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	_, err := c.ExecuteODoH(context.Background(), msg, &config.UpstreamServer{
		Address:       srv.URL + "/dns-query",
		SkipTLSVerify: true,
	})
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("ExecuteODoH error = %v, want the unfollowed HTTP 302 status", err)
	}
	if n := followed.Load(); n != 0 {
		t.Fatalf("redirect was followed: landing server hit %d time(s)", n)
	}
}

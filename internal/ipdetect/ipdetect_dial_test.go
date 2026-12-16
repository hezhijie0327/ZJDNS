package ipdetect

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestDetect_DialContextSeam pins the proxy seam: with a DialContext set,
// detection travels only through it — the UDP DNS path cannot ride a TCP
// dialer — and reports the address the far end sees, which for a proxied
// deployment is the proxy's egress, not the direct route's.
func TestDetect_DialContextSeam(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fl=abc\nip=203.0.113.7\nts=1\n")) //nolint:errcheck // best-effort test body
	}))
	defer srv.Close()

	var dials atomic.Int32
	d := &Detector{
		TraceURL: "http://trace.example.invalid/cdn-cgi/trace",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	got := d.IPv4()
	if got == nil || got.String() != "203.0.113.7" {
		t.Fatalf("IPv4 through the seam = %v, want 203.0.113.7", got)
	}
	if dials.Load() != 1 {
		t.Errorf("dials = %d, want exactly 1 through the seam", dials.Load())
	}
}

// TestDetect_FamilyGuardBehindProxy pins the family check on a proxied
// answer: the proxy decides which egress family it uses, and a v6 answer to
// an IPv4 detection is discarded rather than advertised as the IPv4 egress.
func TestDetect_FamilyGuardBehindProxy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ip=2001:db8::1\n")) //nolint:errcheck // best-effort test body
	}))
	defer srv.Close()

	d := &Detector{
		TraceURL: "http://trace.example.invalid/cdn-cgi/trace",
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	if got := d.IPv4(); got != nil {
		t.Fatalf("IPv4 detection accepted a v6 answer through the proxy: %v", got)
	}
}

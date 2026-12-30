package latency

import (
	"testing"
)

// TestHTTP3ProbeClientsAreThrowaway pins the cold-handshake contract for the
// HTTP/3 branch: an http3.Transport keeps its QUIC connections alive and has
// no DisableKeepAlives, so it can never join the (keep-alives-off) pool —
// every probe builds a throwaway transport, or the second probe on the same
// key times a warm connection while the TLS probes time cold handshakes.
func TestHTTP3ProbeClientsAreThrowaway(t *testing.T) {
	c1, close1 := newHTTP3ProbeClient()
	defer close1()
	c2, close2 := newHTTP3ProbeClient()
	defer close2()
	if c1 == c2 {
		t.Fatal("HTTP/3 probe clients are shared — the second probe times a warm QUIC connection, biased against the TLS probes' cold handshakes")
	}
}

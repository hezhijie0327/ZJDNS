package dnscrypt

import (
	"context"
	"testing"
	"time"
)

// TestSaturatedHandshakeTruncates verifies the saturated path (§11.3): an
// oversized certificate reply is answered with a truncated TC response
// within the request budget instead of being dropped silently.
func TestSaturatedHandshakeTruncates(t *testing.T) {
	srv := relayServer(t, nil)
	client := relayClient(t)

	// A minimal provider-certificate TXT query — its reply (classical cert
	// TXT) is several times the query size.
	query := certQueryBytes(t)

	srv.handleSaturated(context.Background(), query, client.LocalAddr(), client)
	_ = client.SetReadDeadline(time.Now().Add(relayTestTimeout))
	buf := make([]byte, 4096)
	n, _, err := client.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("no saturated-path response: %v", err)
	}
	if n > len(query) {
		t.Fatalf("saturated reply of %d bytes exceeds the %d-byte request", n, len(query))
	}
	// TC flag (offset 2, bit 0x02): the client must be sent retry-over-TCP.
	if buf[2]&0x02 == 0 {
		t.Fatal("oversized saturated reply must carry the TC flag")
	}
}

package dnscrypt

import (
	"context"
	"net/netip"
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

	srv.handleSaturated(context.Background(), query, client.LocalAddr(), client, nil)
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

// TestSaturatedSharedRelayDrops pins the shared-port twin of the dedicated
// saturation discipline: HandleSharedUDPPacketSaturated drops a relay query
// (a full upstream round trip is never cheap work) instead of forwarding it
// — the former shared-port inline path ran relayExchange on the client's
// drain goroutine, stalling every later datagram of that client.
func TestSaturatedSharedRelayDrops(t *testing.T) {
	srv := relayServer(t, relayLoopbackPolicy(44000))
	client := relayClient(t)
	target := startRelayTarget(t, func(query []byte) [][]byte {
		t.Error("saturated shared-port path forwarded a relay query to the target")
		return nil
	})
	defer func() { _ = target.sock.Close() }()

	srv.HandleSharedUDPPacketSaturated(context.Background(),
		relayPacket(netip.MustParseAddr("127.0.0.1"), target.addr.Port(), opaqueInner(64)),
		client.LocalAddr(), client)
	// No forward, no response — the assertion inside the target handler is
	// the real check; give the goroutine model a beat via the timeout-less
	// synchronous return.
}

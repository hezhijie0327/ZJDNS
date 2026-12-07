package edns

import (
	"testing"

	"codeberg.org/miekg/dns"
)

func TestQueryTCPKeepalive(t *testing.T) {
	if QueryTCPKeepalive(nil) {
		t.Error("nil request must not report keepalive")
	}
	if QueryTCPKeepalive(new(dns.Msg)) {
		t.Error("option-free request must not report keepalive")
	}
	req := new(dns.Msg)
	req.Pseudo = append(req.Pseudo, &dns.TCPKEEPALIVE{})
	if !QueryTCPKeepalive(req) {
		t.Error("request carrying TCPKEEPALIVE must report keepalive")
	}
}

func TestTCPKeepaliveTimeout(t *testing.T) {
	tests := []struct {
		protocol string
		want     uint16
	}{
		{"tcp", 1200}, // DefaultTCPIdleTimeout 120s in 100ms units
		{"tls", 600},  // DoT per-message idle 60s
		{"tlcp", 600}, // TLCP DoT per-message idle 60s
		{"udp", 0},    // §3.3.1: TCP-only
		{"https", 0},  // HTTP layer manages idle
		{"quic", 0},   // QUIC transport keepalive
		{"dtlcp", 0},  // datagram
		{"", 0},
	}
	for _, tc := range tests {
		if got := TCPKeepaliveTimeout(tc.protocol); got != tc.want {
			t.Errorf("protocol %q: got %d, want %d", tc.protocol, got, tc.want)
		}
	}
}

func TestAttachTCPKeepalive(t *testing.T) {
	AttachTCPKeepalive(nil) // must not panic

	msg := new(dns.Msg)
	AttachTCPKeepalive(msg)
	if len(msg.Pseudo) != 1 {
		t.Fatalf("pseudo options = %d, want 1", len(msg.Pseudo))
	}
	ka, ok := msg.Pseudo[0].(*dns.TCPKEEPALIVE)
	if !ok {
		t.Fatalf("option type %T, want *dns.TCPKEEPALIVE", msg.Pseudo[0])
	}
	if ka.Timeout != 0 {
		t.Fatalf("client query TIMEOUT = %d, want 0 (RFC 7828 §3.2.1: clients MUST omit the value)", ka.Timeout)
	}

	// Idempotent: an upper-layer retry reusing the message must not stack it.
	AttachTCPKeepalive(msg)
	if len(msg.Pseudo) != 1 {
		t.Fatalf("pseudo options after re-attach = %d, want 1", len(msg.Pseudo))
	}
}

func TestAdvertisedKeepalive(t *testing.T) {
	if _, ok := AdvertisedKeepalive(nil); ok {
		t.Error("nil response must not report an advertisement")
	}
	if _, ok := AdvertisedKeepalive(new(dns.Msg)); ok {
		t.Error("option-free response must not report an advertisement")
	}
	resp := new(dns.Msg)
	resp.Pseudo = append(resp.Pseudo, &dns.TCPKEEPALIVE{Timeout: 150})
	units, ok := AdvertisedKeepalive(resp)
	if !ok {
		t.Fatal("response carrying TCPKEEPALIVE must report an advertisement")
	}
	if units != 150 {
		t.Fatalf("advertised units = %d, want 150", units)
	}
}

// RFC 5001 NSID tests: request detection (§2.1/§2.2), server identifier
// resolution, and option emission (§2.2/§2.3).
package edns

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// TestQueryNSID pins the §2.2 gate: only the option's PRESENCE in the
// request matters — any payload data MUST be ignored (§2.2), and requests
// without NSID never request identification.
func TestQueryNSID(t *testing.T) {
	with := new(dns.Msg)
	with.UDPSize = 1232
	with.Pseudo = []dns.RR{&dns.NSID{Nsid: "deadbeef"}} // payload must be ignored
	if !QueryNSID(with) {
		t.Fatal("request with an NSID option (payload included) must be detected")
	}

	without := new(dns.Msg)
	without.UDPSize = 1232
	if QueryNSID(without) {
		t.Fatal("request without NSID must not request identification")
	}
	if QueryNSID(nil) {
		t.Fatal("nil request must not panic or request identification")
	}
}

// TestServerNSID: the identifier resolves once from the OS hostname
// (falling back to the constant when unavailable) and respects the 128-byte
// sanity cap.
func TestServerNSID(t *testing.T) {
	first := ServerNSID()
	if first == "" {
		t.Fatal("NSID identifier must never be empty")
	}
	if len(first) > maxNSIDPayload {
		t.Fatalf("NSID payload %d bytes exceeds the %d-byte cap", len(first), maxNSIDPayload)
	}
	if again := ServerNSID(); again != first {
		t.Fatalf("NSID identifier is not stable: %q then %q", first, again)
	}
	host, err := os.Hostname()
	if err == nil && host != "" && first != host[:min(len(host), maxNSIDPayload)] {
		t.Fatalf("NSID = %q, want the OS hostname %q", first, host)
	}
	if err != nil || host == "" {
		if first != config.DefaultProjectName {
			t.Fatalf("unavailable hostname must fall back to %q, got %q", config.DefaultProjectName, first)
		}
	}
}

// TestApplyToMessage_NSID pins §2.2 emission: the option goes out only to
// clients that requested it, carrying the server identifier as payload.
func TestApplyToMessage_NSID(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{NSID: true})
	var nsid *dns.NSID
	for _, rr := range msg.Pseudo {
		if n, ok := rr.(*dns.NSID); ok {
			nsid = n
			break
		}
	}
	if nsid == nil {
		t.Fatal("NSID request did not produce a response NSID option")
	}
	payload, err := hex.DecodeString(nsid.Nsid)
	if err != nil {
		t.Fatalf("NSID payload is not hex: %v", err)
	}
	if string(payload) != ServerNSID() {
		t.Fatalf("NSID payload = %q, want the server identifier %q", payload, ServerNSID())
	}

	plain := new(dns.Msg)
	h.ApplyToMessage(plain, MessageOptions{})
	for _, rr := range plain.Pseudo {
		if _, ok := rr.(*dns.NSID); ok {
			t.Fatal("NSID emitted without a request — §2.2 forbids unprompted NSID")
		}
	}

	// The option must survive wire round-trip (hex-packed, two digits per
	// octet).
	packed := new(dns.Msg)
	h.ApplyToMessage(packed, MessageOptions{NSID: true})
	packed.ID = 1
	if err := packed.Pack(); err != nil {
		t.Fatalf("pack NSID response: %v", err)
	}
	rt := new(dns.Msg)
	rt.Data = packed.Data
	if err := rt.Unpack(); err != nil {
		t.Fatalf("unpack NSID response: %v", err)
	}
	found := false
	for _, rr := range rt.Pseudo {
		if n, ok := rr.(*dns.NSID); ok && strings.EqualFold(n.Nsid, hex.EncodeToString([]byte(ServerNSID()))) {
			found = true
		}
	}
	if !found {
		t.Fatal("NSID option lost in the wire round trip")
	}
}

// TestApplyToMessage_ScopeEcho pins the §7.3.2 scope handling: a response
// echoes the caller-supplied scope masked to the family width; a request
// (outbound query) always carries scope 0 (§6).
func TestApplyToMessage_ScopeEcho(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	echo := &ECSOption{
		Family:       1,
		SourcePrefix: 24,
		ScopePrefix:  24,
		Address:      []byte{192, 0, 2, 0},
	}
	msg := new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{ECS: echo})
	sub := subnetOf(msg)
	if sub == nil || sub.Scope != 24 {
		t.Fatalf("response scope = %v, want the authoritative's 24", sub)
	}

	wide := &ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 99, Address: []byte{192, 0, 2, 0}}
	msg = new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{ECS: wide})
	if sub = subnetOf(msg); sub == nil || sub.Scope != 32 {
		t.Fatalf("response scope = %v, want masked to the v4 width 32", sub)
	}

	// Requests always carry scope 0.
	msg = new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{ECS: echo, IsRequest: true})
	if sub = subnetOf(msg); sub == nil || sub.Scope != 0 {
		t.Fatalf("request scope = %v, want 0 (RFC 7871 §6)", sub)
	}
}

func subnetOf(msg *dns.Msg) *dns.SUBNET {
	for _, rr := range msg.Pseudo {
		if s, ok := rr.(*dns.SUBNET); ok {
			return s
		}
	}
	return nil
}

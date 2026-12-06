package edns

import (
	"net/netip"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestApplyToMessage_Keepalive(t *testing.T) {
	h, _ := NewHandler(config.ECSConfig{})
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, "example.com.", dns.TypeA)

	// tcpKeepaliveTimeout=0 -> no keepalive option in response
	h.ApplyToMessage(msg, MessageOptions{ClientWantsPadding: true})
	for _, o := range msg.Pseudo {
		if _, ok := o.(*dns.TCPKEEPALIVE); ok {
			t.Error("unexpected keepalive option with timeout=0")
		}
	}

	// tcpKeepaliveTimeout=1200 -> keepalive option present in response
	msg2 := new(dns.Msg)
	dnsutil.SetQuestion(msg2, "example.com.", dns.TypeA)
	h.ApplyToMessage(msg2, MessageOptions{ClientWantsPadding: true, TCPKeepalive: 1200})
	var found bool
	for _, o := range msg2.Pseudo {
		if ka, ok := o.(*dns.TCPKEEPALIVE); ok {
			found = true
			if ka.Timeout != 1200 {
				t.Errorf("expected timeout=1200, got %d", ka.Timeout)
			}
		}
	}
	if !found {
		t.Error("expected keepalive option with timeout=1200")
	}

	// tcpKeepaliveTimeout=1200 but isRequest=true -> no keepalive (client-side)
	msg3 := new(dns.Msg)
	dnsutil.SetQuestion(msg3, "example.com.", dns.TypeA)
	h.ApplyToMessage(msg3, MessageOptions{IsRequest: true, ClientWantsPadding: true, TCPKeepalive: 1200})
	for _, o := range msg3.Pseudo {
		if _, ok := o.(*dns.TCPKEEPALIVE); ok {
			t.Error("keepalive should not be included in requests")
		}
	}
}

func TestBuildCookieResponse(t *testing.T) {
	client := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	server := []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20}

	result := BuildCookieResponse(client, server)
	if result == "" {
		t.Error("BuildCookieResponse should not return empty")
	}

	resultInvalid := BuildCookieResponse([]byte{0, 0}, server)
	if resultInvalid != "" {
		t.Error("BuildCookieResponse should return empty for invalid client cookie")
	}
}

// TestApplyToMessage_RequestFlags verifies the RFC 9824 CO bit on upstream
// (request) messages.  RFC 6975 algorithm advertisements are deliberately
// not sent: they are pure optimisation hints, and some authorities (e.g.
// Tencent NS) drop queries carrying them together with unknown EDNS options
// such as MQTYPE-Query.
func TestApplyToMessage_RequestFlags(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{IsRequest: true, ClientWantsPadding: true})

	if !msg.CompactAnswers {
		t.Error("request must set the CO (Compact Answers OK) bit (RFC 9824)")
	}
	for _, o := range msg.Pseudo {
		switch o.(type) {
		case *dns.DAU, *dns.DHU, *dns.N3U:
			t.Error("RFC 6975 advertisements must not be sent")
		}
	}
}

// TestApplyToMessage_ResponseNoAlgorithmOptions verifies responses do not
// carry the request-only CO bit and algorithm options.
func TestApplyToMessage_ResponseNoAlgorithmOptions(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	msg := new(dns.Msg)
	h.ApplyToMessage(msg, MessageOptions{ClientWantsPadding: true})

	if msg.CompactAnswers {
		t.Error("response must not set the CO bit")
	}
	for _, o := range msg.Pseudo {
		switch o.(type) {
		case *dns.DAU, *dns.DHU, *dns.N3U:
			t.Errorf("response must not carry RFC 6975 options, got %T", o)
		}
	}
}

// TestApplyToMessage_ECSClamp pins RFC 7871 §7.1.1: outgoing (upstream)
// queries carry the SHORTER of the client's source prefix and the resolver
// maximum (/24 v4, /56 v6), with the address truncated to match; the
// client-facing echo (isRequest=false) is untouched.
func TestApplyToMessage_ECSClamp(t *testing.T) {
	h := &Handler{}
	ecs := &ECSOption{Family: 1, SourcePrefix: 32, ScopePrefix: 0, Address: netip.MustParseAddr("203.0.113.77").AsSlice()}

	out := new(dns.Msg)
	h.ApplyToMessage(out, MessageOptions{ECS: ecs, IsRequest: true})
	sub := ecsOf(out)
	if sub == nil {
		t.Fatal("no ECS option attached to the upstream query")
	}
	if sub.Netmask != DefaultECSv4Len {
		t.Errorf("outgoing source prefix = %d, want %d (RFC 7871 §7.1.1)", sub.Netmask, DefaultECSv4Len)
	}
	if want := netip.MustParseAddr("203.0.113.0"); sub.Address.Compare(want) != 0 {
		t.Errorf("outgoing address = %s, want %s (truncated to the prefix)", sub.Address, want)
	}

	echo := new(dns.Msg)
	h.ApplyToMessage(echo, MessageOptions{ECS: ecs})
	if sub := ecsOf(echo); sub == nil || sub.Netmask != 32 {
		t.Errorf("client echo must keep the client's /32, got %+v", sub)
	}
}

func ecsOf(msg *dns.Msg) *dns.SUBNET {
	for _, o := range msg.Pseudo {
		if s, ok := o.(*dns.SUBNET); ok {
			return s
		}
	}
	return nil
}

// TestOutboundECS pins the clamped copy (RFC 7871 §7.1.1) the response
// verification is keyed on (§7.3): the client's original option is never
// mutated, the copy carries the capped prefix with the masked address, and
// an invalid address degrades to nil — exactly the condition under which
// ApplyToMessage omits the option.
func TestOutboundECS(t *testing.T) {
	if got := OutboundECS(nil); got != nil {
		t.Errorf("OutboundECS(nil) = %+v, want nil", got)
	}

	client := &ECSOption{Family: 1, SourcePrefix: 32, Address: netip.MustParseAddr("203.0.113.77").AsSlice()}
	out := OutboundECS(client)
	if client.SourcePrefix != 32 {
		t.Error("the client's original option must be untouched")
	}
	if out == nil || out.SourcePrefix != DefaultECSv4Len {
		t.Fatalf("outbound prefix = %+v, want %d", out, DefaultECSv4Len)
	}
	if want := netip.MustParseAddr("203.0.113.0").AsSlice(); string(out.Address) != string(want) {
		t.Errorf("outbound address = %v, want %v (masked)", out.Address, want)
	}

	// A prefix already within the cap is copied unchanged (masked address
	// preserved for verification).
	inner := &ECSOption{Family: 1, SourcePrefix: 24, Address: netip.MustParseAddr("203.0.113.0").AsSlice()}
	if got := OutboundECS(inner); got == nil || got.SourcePrefix != 24 {
		t.Errorf("OutboundECS(/24) = %+v, want an unchanged /24 copy", got)
	}

	if got := OutboundECS(&ECSOption{Family: 1, SourcePrefix: 24, Address: nil}); got != nil {
		t.Errorf("OutboundECS(invalid address) = %+v, want nil", got)
	}
}

// TestApplyToMessage_ResponseDOEcho pins RFC 3225 §3 (D1): the response OPT
// mirrors the query's DO bit — pre-packed cache wire never carries it, so
// the echo is applied at re-pack time.  A DO=0 response keeps DO clear.
func TestApplyToMessage_ResponseDOEcho(t *testing.T) {
	h := &Handler{}

	doMsg := new(dns.Msg)
	h.ApplyToMessage(doMsg, MessageOptions{Security: true})
	if !doMsg.Security {
		t.Error("response OPT must echo the query's DO bit (RFC 3225 §3)")
	}
	if err := doMsg.Pack(); err != nil {
		t.Fatal(err)
	}
	unpacked := new(dns.Msg)
	unpacked.Data = doMsg.Data
	if err := unpacked.Unpack(); err != nil {
		t.Fatal(err)
	}
	if !unpacked.Security {
		t.Error("packed wire OPT DO bit not set")
	}

	plainMsg := new(dns.Msg)
	h.ApplyToMessage(plainMsg, MessageOptions{})
	if plainMsg.Security {
		t.Error("DO=0 query must get a DO=0 response (RFC 3225 §3)")
	}
}

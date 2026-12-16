package edns

import (
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestHasPaddingOption_NoPseudo_LegacyClient(t *testing.T) {
	req := &dns.Msg{}
	if !HasPaddingOption(req) {
		t.Error("legacy client (no EDNS) should default to padding")
	}
}

func TestHasPaddingOption_WithPadding(t *testing.T) {
	req := &dns.Msg{
		Pseudo: []dns.RR{&dns.PADDING{Padding: "00"}},
	}
	if !HasPaddingOption(req) {
		t.Error("client with PADDING option should be padded")
	}
}

func TestHasPaddingOption_WithoutPadding(t *testing.T) {
	// EDNS presence is the UDPSize header field (the fork merges OPT fields
	// into the Msg header on Unpack); Pseudo holds only the options.
	req := &dns.Msg{}
	req.UDPSize = 1232 // UDPSize lives in the embedded header struct — set by assignment
	req.Pseudo = []dns.RR{&dns.EDE{InfoCode: dns.ExtendedErrorBlocked}}
	if HasPaddingOption(req) {
		t.Error("client with EDNS but no PADDING opted out — should NOT pad")
	}
}

// paddedMsg creates a message with a non-empty Pseudo section, simulating
// the production path where ECS/Cookie/EDE options are already present so
// the OPT record overhead is already accounted for in the initial Pack().
func paddedMsg(qname string) *dns.Msg {
	msg := new(dns.Msg)
	_ = dnsutil.SetQuestion(msg, qname, dns.TypeA)
	msg.Pseudo = append(msg.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorOther})
	return msg
}

func TestAddPadding_NotSecure(t *testing.T) {
	msg := paddedMsg("example.com.")
	n := addPadding(msg, false, 128, true)
	if n != 0 {
		t.Errorf("insecure connection should not add padding, got %d bytes", n)
	}
}

// TestPadResponse_SecureAligned pins the short-circuit-response padding rule:
// on a secure transport with the client opted in, the message is block-aligned
// to the RFC 8467 §4.1 response block (468).  Every other combination adds
// nothing — RFC 7830 §6 forbids the option on an unencrypted transport and §4
// ties the MUST to a query that carried it — the same rule as the finalize
// path (addPadding).
func TestPadResponse_SecureAligned(t *testing.T) {
	secure := paddedMsg("example.com.")
	if n := PadResponse(secure, true, true); n <= 0 {
		t.Fatalf("secure opt-in response padding = %d bytes, want block alignment", n)
	}
	if (len(secure.Data)-dns.MsgPrefixSize)%config.DefaultPaddingResponseBlockSize != 0 {
		t.Errorf("secure response wire length %d not aligned to %d (RFC 8467 §4.1)",
			len(secure.Data)-dns.MsgPrefixSize, config.DefaultPaddingResponseBlockSize)
	}

	// The BADVERS short-circuit: its OPT needs no zero-length carrier — Pack
	// emits it for the extended rcode and the payload size.
	plain := new(dns.Msg)
	_ = dnsutil.SetQuestion(plain, "example.com.", dns.TypeA)
	plain.Rcode, plain.UDPSize = dns.RcodeBadVers, 1232
	if n := PadResponse(plain, false, true); n != 0 || len(plain.Pseudo) != 0 {
		t.Errorf("plaintext response: %d padding bytes, %d options — want none (RFC 7830 §6)", n, len(plain.Pseudo))
	}
	if err := plain.Pack(); err != nil {
		t.Fatalf("plaintext BADVERS pack failed: %v", err)
	}
	var wire dns.Msg
	wire.Data = plain.Data
	if err := wire.Unpack(); err != nil {
		t.Fatalf("plaintext BADVERS unpack failed: %v", err)
	}
	if wire.Rcode != dns.RcodeBadVers || wire.UDPSize != 1232 {
		t.Errorf("plaintext BADVERS round trip: rcode %d, udpsize %d — the OPT must survive without a carrier", wire.Rcode, wire.UDPSize)
	}

	optOut := paddedMsg("example.com.")
	if n := PadResponse(optOut, true, false); n != 0 || len(optOut.Pseudo) != 1 {
		t.Errorf("client opted out: %d padding bytes, %d options — want 0 and the original 1", n, len(optOut.Pseudo))
	}
}

func TestAddPadding_ClientOptOut(t *testing.T) {
	msg := paddedMsg("example.com.")
	n := addPadding(msg, true, 128, false)
	if n != 0 {
		t.Errorf("client opted out of padding, got %d bytes", n)
	}
}

func TestAddPadding_Secure_AddsPadding(t *testing.T) {
	msg := paddedMsg("example.com.")
	n := addPadding(msg, true, 128, true)
	if n == 0 {
		t.Error("secure connection with padding enabled should add padding")
	}

	hasPadding := false
	for _, o := range msg.Pseudo {
		if p, ok := o.(*dns.PADDING); ok && p.Padding != "" {
			hasPadding = true
			break
		}
	}
	if !hasPadding {
		t.Error("no PADDING pseudo-record found after addPadding")
	}

	_ = msg.Pack()
	// Alignment applies to the bare message — Msg.Data's 2-byte length
	// prefix is a transport artifact, not part of the padded size.
	if (len(msg.Data)-dns.MsgPrefixSize)%128 != 0 {
		t.Errorf("repacked wire length %d not aligned to 128-byte block", len(msg.Data)-dns.MsgPrefixSize)
	}
}

func TestAddPadding_BlockAlignment(t *testing.T) {
	for _, blockSize := range []int{64, 128, 256, 512} {
		msg := paddedMsg("example.com.")

		addPadding(msg, true, blockSize, true)
		_ = msg.Pack()

		if (len(msg.Data)-dns.MsgPrefixSize)%blockSize != 0 {
			t.Errorf("block=%d: repacked wire length %d not aligned", blockSize, len(msg.Data)-dns.MsgPrefixSize)
		}
	}
}

func TestAddPadding_PaddingBytesAreRandom(t *testing.T) {
	msg1 := paddedMsg("example.com.")
	addPadding(msg1, true, 128, true)

	msg2 := paddedMsg("example.com.")
	addPadding(msg2, true, 128, true)

	var p1, p2 string
	for _, o := range msg1.Pseudo {
		if p, ok := o.(*dns.PADDING); ok {
			p1 = p.Padding
		}
	}
	for _, o := range msg2.Pseudo {
		if p, ok := o.(*dns.PADDING); ok {
			p2 = p.Padding
		}
	}

	if p1 == "" || p2 == "" {
		t.Fatal("padding not found in message")
	}
	if p1 == p2 {
		t.Error("padding bytes should be random — two calls produced identical padding")
	}
}

package dnsutil

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// buildTruncatable packs a NOERROR response with one A answer and optionally
// an EDNS OPT in Additional, returning the wire.
func buildTruncatable(t *testing.T, withOPT bool) []byte {
	t.Helper()
	resp := SetReply(new(dns.Msg), dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA))
	resp.Answer = append(resp.Answer, &dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 60, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("93.184.216.34"),
	})
	if withOPT {
		resp.Extra = append(resp.Extra, &dns.OPT{Hdr: dns.Header{Name: "."}})
	}
	if err := resp.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return resp.Data
}

// TestTruncateWire_NoOPT asserts the OPT-less truncation stays parseable:
// ARCOUNT must be zeroed, not left at the pre-truncation value.
func TestTruncateWire_NoOPT(t *testing.T) {
	wire := buildTruncatable(t, false)
	truncated := TruncateWire(wire)
	if len(truncated) >= len(wire) {
		t.Fatalf("wire was not truncated: %d -> %d", len(wire), len(truncated))
	}
	un := new(dns.Msg)
	un.Data = truncated
	if err := un.Unpack(); err != nil {
		t.Fatalf("truncated wire without OPT does not unpack: %v", err)
	}
	if !un.Truncated {
		t.Fatal("TC bit not set")
	}
	if len(un.Answer) != 0 || len(un.Ns) != 0 || len(un.Extra) != 0 {
		t.Fatalf("truncated response must carry no RRs, got %d/%d/%d",
			len(un.Answer), len(un.Ns), len(un.Extra))
	}
}

// TestTruncateWire_PrefixRewritten asserts the fork-style envelope stays
// truthful: the DTLS/DTLCP frame writer sends the 2-byte prefix on the wire,
// so a stale prefix (the pre-truncation body length) makes the peer's frame
// reader wait for body bytes that never arrive and stalls the pipelined
// connection until its idle timeout closes it.  UDP never surfaced this —
// its write path strips the prefix — which is exactly why the DTLS E2E
// regression (docs/debug RFC 9715 scenario over a DTLS upstream) is the
// real gate for it.
func TestTruncateWire_PrefixRewritten(t *testing.T) {
	wire := buildTruncatable(t, true)
	truncated := TruncateWire(wire)
	prefix := binary.BigEndian.Uint16(truncated[:dns.MsgPrefixSize])
	if int(prefix) != len(truncated)-dns.MsgPrefixSize {
		t.Fatalf("stale envelope: prefix=%d body=%d — DTLS peers would stall waiting for the missing body bytes",
			prefix, len(truncated)-dns.MsgPrefixSize)
	}
}

// TestTruncateWire_WithOPT asserts the trailing OPT survives with ARCOUNT=1.
func TestTruncateWire_WithOPT(t *testing.T) {
	wire := buildTruncatable(t, true)
	truncated := TruncateWire(wire)
	un := new(dns.Msg)
	un.Data = truncated
	if err := un.Unpack(); err != nil {
		t.Fatalf("truncated wire with OPT does not unpack: %v", err)
	}
	if !un.Truncated {
		t.Fatal("TC bit not set")
	}
	// Unpack consumes the OPT RR into UDPSize (max(advertised, MinMsgSize));
	// a non-zero UDPSize proves the preserved OPT parsed cleanly.
	if un.UDPSize == 0 {
		t.Fatal("preserved OPT was not parsed — UDPSize still zero")
	}
	if got := binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+10 : dns.MsgPrefixSize+12]); got != 1 {
		t.Fatalf("ARCOUNT = %d, want 1 (the OPT)", got)
	}
}

// TestTruncateWire_MalformedQuestionSealed asserts the malformed-question
// early return produces the same self-consistent frame as the success
// epilogue: TC set, every RR section count zeroed, and the 2-byte envelope
// rewritten to the header length — a bare return here re-opens the stale-
// envelope stall (TestTruncateWire_PrefixRewritten) on the malformed path.
func TestTruncateWire_MalformedQuestionSealed(t *testing.T) {
	wire := buildTruncatable(t, true)
	// Cut mid-question: SkipWireName runs off the end → the malformed
	// question early return.
	wire = wire[:dns.MsgPrefixSize+dns.MsgHeaderSize+4]
	truncated := TruncateWire(wire)
	if len(truncated) != dns.MsgPrefixSize+dns.MsgHeaderSize {
		t.Fatalf("malformed-question truncation kept %d body bytes, want the bare header", len(truncated)-dns.MsgPrefixSize)
	}
	if truncated[dns.MsgPrefixSize+2]&0x02 == 0 {
		t.Fatal("TC bit not set on the malformed-question truncation")
	}
	for _, c := range []struct {
		off  int
		name string
	}{
		{6, "ANCOUNT"}, {8, "NSCOUNT"}, {10, "ARCOUNT"},
	} {
		if got := binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+c.off : dns.MsgPrefixSize+c.off+2]); got != 0 {
			t.Fatalf("%s = %d, want 0", c.name, got)
		}
	}
	if got := binary.BigEndian.Uint16(truncated[:2]); got != dns.MsgHeaderSize {
		t.Fatalf("stale envelope: prefix=%d, want %d (the header length)", got, dns.MsgHeaderSize)
	}
}

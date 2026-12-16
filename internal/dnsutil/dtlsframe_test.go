package dnsutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// packed returns a private copy of msg's fork-style packed wire.
func packed(tb testing.TB, msg *dns.Msg) []byte {
	tb.Helper()
	if err := msg.Pack(); err != nil {
		tb.Fatalf("pack: %v", err)
	}
	return bytes.Clone(msg.Data)
}

// TestUnpackDTLSRecord pins the frame + unpack step the pooled and the
// one-shot DTLS/DTLCP response paths share.  The frame test is a heuristic: a
// bare message whose ID equals its own length minus the 2-byte prefix passes
// it and never unpacks as a frame, so a failed framed read is retried as bare
// — dropping it cost the client its whole query budget (1 query in 65536,
// the deterministic fail count of the dtls load row).
func TestUnpackDTLSRecord(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "collide.example.org.", dns.TypeA)

	// Measure first: the ID does not change the packed length.
	bareLen := len(packed(t, msg)) - dns.MsgPrefixSize
	msg.ID = uint16(bareLen - dns.MsgPrefixSize) //nolint:gosec // G115: test message length, protocol-bounded
	wire := packed(t, msg)
	if int(binary.BigEndian.Uint16(wire[dns.MsgPrefixSize:])) != bareLen-dns.MsgPrefixSize {
		t.Fatalf("harness sanity: ID %d + prefix must equal the bare length %d", msg.ID, bareLen)
	}

	// Read at the reserved offset, the way every caller reads a record.
	buf := make([]byte, dns.MsgPrefixSize+bareLen)
	copy(buf[dns.MsgPrefixSize:], wire[dns.MsgPrefixSize:])
	got := new(dns.Msg)
	if err := UnpackDTLSRecord(got, buf, bareLen); err != nil {
		t.Fatalf("bare response whose ID equals its length: %v", err)
	}
	if got.ID != msg.ID || got.Question[0].Header().Name != "collide.example.org." {
		t.Fatalf("unpacked ID %d question %q, want ID %d collide.example.org.", got.ID, got.Question[0].Header().Name, msg.ID)
	}
	if got.Data != nil {
		t.Fatal("Data left attached to the message")
	}

	// A legacy RFC 1035 §4.2.2 frame passes through as is.
	framed := make([]byte, dns.MsgPrefixSize+len(wire))
	copy(framed[dns.MsgPrefixSize:], wire)
	if err := UnpackDTLSRecord(got, framed, len(wire)); err != nil {
		t.Fatalf("legacy framed response: %v", err)
	}
	if got.ID != msg.ID {
		t.Fatalf("framed response ID = %d, want %d", got.ID, msg.ID)
	}

	// A payload that only looks framed is rejected: its body is no DNS
	// message under either reading.
	garbage := make([]byte, dns.MsgPrefixSize+14)
	binary.BigEndian.PutUint16(garbage[dns.MsgPrefixSize:], 14)
	for i := dns.MsgPrefixSize + 2; i < len(garbage); i++ {
		garbage[i] = 0xff
	}
	if err := UnpackDTLSRecord(got, garbage, 14); err == nil {
		t.Fatal("framed-looking garbage unpacked")
	}

	// Too short to carry a DNS message.
	if err := UnpackDTLSRecord(got, make([]byte, dns.MsgPrefixSize+4), 4); !errors.Is(err, ErrShortDTLSRecord) {
		t.Fatalf("short record: %v, want ErrShortDTLSRecord", err)
	}
}

// TestFrameDTLSRecord pins the record framer shared by the DTLS/DTLCP
// one-shot paths: a bare RFC 8094 §3.3 record gets the fork-style prefix
// prepended in place, a legacy RFC 1035 §4.2.2 framed record passes
// through as-is, and a too-short payload returns nil.
func TestFrameDTLSRecord(t *testing.T) {
	// A bare record read at the reserved offset: the prefix must appear in
	// front without moving the payload.
	msg := []byte("bare-record-payload") // ≥ MsgHeaderSize, no framing ambiguity
	buf := make([]byte, dns.MsgPrefixSize+len(msg))
	copy(buf[dns.MsgPrefixSize:], msg)
	frame := FrameDTLSRecord(buf, len(msg))
	if frame == nil {
		t.Fatal("bare record rejected")
	}
	if got := binary.BigEndian.Uint16(frame[:2]); int(got) != len(msg) {
		t.Fatalf("bare prefix = %d, want the payload length %d", got, len(msg))
	}
	if !bytes.Equal(frame[2:], msg) {
		t.Fatalf("bare payload moved: %q, want %q", frame[2:], msg)
	}

	// A legacy framed record (prefix == payload minus the 2-byte prefix) is
	// already the fork-style frame and passes through untouched.
	framed := make([]byte, dns.MsgPrefixSize+len(msg))
	binary.BigEndian.PutUint16(framed, uint16(len(msg))) //nolint:gosec // G115: test payload, protocol-bounded
	copy(framed[dns.MsgPrefixSize:], msg)
	buf2 := make([]byte, dns.MsgPrefixSize+len(framed))
	copy(buf2[dns.MsgPrefixSize:], framed)
	frame2 := FrameDTLSRecord(buf2, len(framed))
	if !bytes.Equal(frame2, framed) {
		t.Fatalf("framed record rewritten: %q, want passthrough %q", frame2, framed)
	}

	// Short payloads are rejected (no DNS message to seal).
	if FrameDTLSRecord(make([]byte, dns.MsgPrefixSize+4), 4) != nil {
		t.Fatal("short bare record accepted")
	}
}

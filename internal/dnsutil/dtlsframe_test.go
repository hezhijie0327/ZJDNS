package dnsutil

import (
	"bytes"
	"encoding/binary"
	"testing"

	"codeberg.org/miekg/dns"
)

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

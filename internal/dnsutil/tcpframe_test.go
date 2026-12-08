package dnsutil

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	mdnsutil "codeberg.org/miekg/dns/dnsutil"
)

// recordingConn records each Write call's payload.  net.Pipe merges reads at
// arbitrary boundaries, so it cannot expose the segmentation structure —
// splitguard's invariants need the per-write slices.
type recordingConn struct {
	writes [][]byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, slices.Clone(p))
	return len(p), nil
}
func (c *recordingConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *recordingConn) Close() error                     { return nil }
func (c *recordingConn) LocalAddr() net.Addr              { return nil }
func (c *recordingConn) RemoteAddr() net.Addr             { return nil }
func (c *recordingConn) SetDeadline(time.Time) error      { return nil }
func (c *recordingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *recordingConn) SetWriteDeadline(time.Time) error { return nil }

// testGoogleQuery packs a realistic www.google.com A question (the same shape
// the splitguard POC segments).
func testGoogleQuery(t *testing.T) []byte {
	t.Helper()
	m := &dns.Msg{}
	mdnsutil.SetQuestion(m, "www.google.com.", dns.TypeA)
	if err := m.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return m.Data
}

// TestWriteTCPMsgSegmented_ReassemblyAndBounds verifies the splitguard
// invariants for DNS frames: segments reassemble to the original message,
// at most 3 segments are emitted (Verisign .com/.net Atlas authorities RST
// ≥4 tiny segments), segment 0 keeps the 2-byte length prefix + 12-byte DNS
// header intact, and the SLD label is split even under long subdomains.
func TestWriteTCPMsgSegmented_ReassemblyAndBounds(t *testing.T) {
	names := []struct {
		qname string
		sld   string
	}{
		{"www.google.com.", "google"},
		{"very-long-subdomain-prefix-1234567890.google.com.", "google"},
		{"twitter.com.", "twitter"},
		{"x.com.", "com"},
	}
	const segSize = 4

	for _, tc := range names {
		t.Run(tc.qname, func(t *testing.T) {
			m := &dns.Msg{}
			mdnsutil.SetQuestion(m, tc.qname, dns.TypeA)
			if err := m.Pack(); err != nil {
				t.Fatalf("pack: %v", err)
			}
			msg := m.Data

			for range 20 {
				conn := &recordingConn{}
				n, err := WriteTCPMsgSegmented(conn, msg, segSize)
				if err != nil {
					t.Fatalf("write: %v", err)
				}
				if n != len(msg) {
					t.Fatalf("total written = %d, want %d", n, len(msg))
				}
				if len(conn.writes) < 2 || len(conn.writes) > 3 {
					t.Fatalf("segments = %d, want [2, 3]", len(conn.writes))
				}

				// Reassembly invariant: concatenation equals the original message.
				var reassembled []byte
				for _, w := range conn.writes {
					reassembled = append(reassembled, w...)
				}
				if !bytes.Equal(reassembled, msg) {
					t.Fatal("segments must reassemble to the original message")
				}

				// Segment 0 carries the intact 2-byte prefix + 12-byte DNS header.
				if len(conn.writes[0]) < dns.MsgPrefixSize+12+1 {
					t.Fatalf("first segment len=%d, want ≥%d", len(conn.writes[0]), dns.MsgPrefixSize+12+1)
				}
				if !bytes.Equal(conn.writes[0][:2], msg[:2]) {
					t.Fatal("first segment must start with the 2-byte length prefix")
				}

				// Target label must never appear intact inside a single segment.
				for i, w := range conn.writes {
					if bytes.Contains(w, []byte(tc.sld)) {
						t.Fatalf("segment %d contains intact %q: %v", i, tc.sld, w)
					}
				}
			}
		})
	}
}

// TestWriteTCPMsgSegmented_NoCompleteLabel verifies the DPI-evasion property
// the splitguard POC demonstrates: with segSize smaller than the longest
// label, no single TCP write contains a complete domain label, so a DPI that
// inspects individual segments cannot match it.
func TestWriteTCPMsgSegmented_NoCompleteLabel(t *testing.T) {
	msg := testGoogleQuery(t)
	conn := &recordingConn{}
	if _, err := WriteTCPMsgSegmented(conn, msg, 4); err != nil {
		t.Fatalf("write: %v", err)
	}
	for i, w := range conn.writes {
		if bytes.Contains(w, []byte("google")) {
			t.Fatalf("segment %d contains the complete %q label: %v", i, "google", w)
		}
	}
}

func TestWriteTCPMsgSegmented_NoSegment(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	msg := []byte{0x00, 0x10, 0x01, 0x02, 0x03, 0x04}
	go func() {
		buf := make([]byte, 100)
		n, _ := server.Read(buf)
		if n != len(msg) {
			t.Errorf("expected %d bytes, got %d", len(msg), n)
		}
	}()

	n, err := WriteTCPMsgSegmented(client, msg, 0)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != len(msg) {
		t.Errorf("expected %d bytes written, got %d", len(msg), n)
	}
}

func TestWriteTCPMsgSegmented_Segment(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	msg := []byte{0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD}
	go func() {
		buf := make([]byte, 100)
		var total int
		for total < len(msg) {
			n, err := server.Read(buf[total:])
			if err != nil {
				return
			}
			total += n
		}
		if total != len(msg) {
			t.Errorf("expected %d bytes total, got %d", len(msg), total)
		}
	}()

	n, err := WriteTCPMsgSegmented(client, msg, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != len(msg) {
		t.Errorf("expected %d bytes written, got %d", len(msg), n)
	}
}

func TestWriteTCPMsgSegmented_SegSizeLargerThanPayload(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	defer func() { _ = client.Close() }()

	msg := []byte{0x00, 0x03, 0x01, 0x02, 0x03}
	go func() {
		buf := make([]byte, 100)
		n, _ := server.Read(buf)
		if n != len(msg) {
			t.Errorf("expected %d bytes, got %d", len(msg), n)
		}
	}()

	n, err := WriteTCPMsgSegmented(client, msg, 100)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n != len(msg) {
		t.Errorf("expected %d bytes written, got %d", len(msg), n)
	}
}

// TestPackStreamFrame_PrePacked verifies the cache-hit direct-send path: a
// response whose Data is populated and RR sections nil must be used verbatim
// as the frame (the fork-style wire already is the stream frame) — re-Packing
// would serialize the nil sections into a header-only wire.
func TestPackStreamFrame_PrePacked(t *testing.T) {
	q := new(dns.Msg)
	mdnsutil.SetQuestion(q, "example.com.", dns.TypeA)
	if err := q.Pack(); err != nil {
		t.Fatal(err)
	}
	wire := q.Data
	msg := new(dns.Msg)
	msg.Data = wire
	msg.Response = true

	dst := make([]byte, 0, 8192)
	frame, aliased, ok := PackStreamFrame(dst, msg)
	if !ok || !aliased {
		t.Fatalf("ok=%v aliased=%v, want true/true", ok, aliased)
	}
	if len(frame) != len(wire) {
		t.Fatalf("frame len = %d, want %d", len(frame), len(wire))
	}
	if !bytes.Equal(frame, wire) {
		t.Fatal("pre-packed wire must be copied verbatim")
	}
	if int(binary.BigEndian.Uint16(frame[:DNSFramePrefixLen])) != len(wire)-dns.MsgPrefixSize {
		t.Fatal("length prefix must carry the bare wire length")
	}
	if msg.Data == nil {
		t.Fatal("pre-packed Data must stay set — its owner releases it via Message.Put")
	}
}

// TestPackStreamFrame_PacksIntoSpare verifies the normal path packs into
// dst's spare capacity and clears Data afterwards.
func TestPackStreamFrame_PacksIntoSpare(t *testing.T) {
	msg := new(dns.Msg)
	mdnsutil.SetQuestion(msg, "example.com.", dns.TypeA)
	msg.Response = true
	msg.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("192.0.2.1")}}

	dst := make([]byte, 0, 8192)
	frame, aliased, ok := PackStreamFrame(dst, msg)
	if !ok || !aliased {
		t.Fatalf("ok=%v aliased=%v, want true/true", ok, aliased)
	}
	if len(frame) <= DNSFramePrefixLen {
		t.Fatal("packed frame must carry a wire")
	}
	if msg.Data != nil {
		t.Fatal("packed Data must be cleared so Message.Put never releases frame memory")
	}
	un := new(dns.Msg)
	un.Data = frame
	if err := un.Unpack(); err != nil {
		t.Fatalf("packed frame does not unpack: %v", err)
	}
	if len(un.Answer) != 1 {
		t.Fatalf("unpacked answer count = %d, want 1", len(un.Answer))
	}
}

// TestPackStreamFrame_OversizeHeapFallback verifies a pre-packed wire larger
// than dst is returned as-is — the fork-style wire already is the frame, so
// it is not copied; aliased is false because the frame is not dst-backed.
func TestPackStreamFrame_OversizeHeapFallback(t *testing.T) {
	wire := make([]byte, 4096)
	msg := new(dns.Msg)
	msg.Data = wire
	msg.Response = true

	dst := make([]byte, 0, 512)
	frame, aliased, ok := PackStreamFrame(dst, msg)
	if !ok || aliased {
		t.Fatalf("ok=%v aliased=%v, want true/false", ok, aliased)
	}
	if len(frame) != len(wire) {
		t.Fatalf("frame len = %d, want %d", len(frame), len(wire))
	}
	if !bytes.Equal(frame, wire) {
		t.Fatal("oversize wire must be returned as the frame as-is")
	}
}

// TestPackStreamFrame_ShortDstHeapFallback verifies a dst without spare
// capacity must not panic — Pack allocates its own buffer and the heap frame
// (fork-style, prefix included) unpacks cleanly.
func TestPackStreamFrame_ShortDstHeapFallback(t *testing.T) {
	msg := new(dns.Msg)
	mdnsutil.SetQuestion(msg, "example.com.", dns.TypeA)
	msg.Response = true
	msg.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 60}, Addr: netip.MustParseAddr("192.0.2.1")}}

	dst := make([]byte, 2) // no spare capacity for prefix + wire
	frame, aliased, ok := PackStreamFrame(dst, msg)
	if !ok || aliased {
		t.Fatalf("ok=%v aliased=%v, want true/false", ok, aliased)
	}
	un := new(dns.Msg)
	un.Data = frame
	if err := un.Unpack(); err != nil {
		t.Fatalf("heap frame does not unpack: %v", err)
	}
	if len(un.Answer) != 1 {
		t.Fatalf("unpacked answer count = %d, want 1", len(un.Answer))
	}
	if msg.Data != nil {
		t.Fatal("packed Data must be cleared so Message.Put never releases heap frame memory")
	}
}

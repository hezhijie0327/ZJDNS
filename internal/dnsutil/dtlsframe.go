package dnsutil

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// ErrShortDTLSRecord is UnpackDTLSRecord's verdict on a record payload too
// short to carry a DNS message.
var ErrShortDTLSRecord = errors.New("dtls record too short")

// TruncateWire shrinks a packed DNS response wire to its header + question
// section, setting the TC bit — the RFC 1035 §6.2 truncation used when a
// datagram response exceeds the transport budget.  A trailing OPT record is
// preserved (RFC 6891 §6.2.5): nil-ing the RR sections at the message level
// would destroy the OPT and leave EDNS clients without their option echo
// (including EDE diagnostics carried inside it).  wire is fork-style
// Msg.Data (2-byte length prefix + message).  Zero allocations on the
// typical wire (no OPT — the truncated slice shares the input's backing).
func TruncateWire(data []byte) []byte {
	if len(data) < dns.MsgPrefixSize+dns.MsgHeaderSize {
		return data
	}
	// Walk the bare message behind the prefix — SkipWireName consumes bare
	// wire.  Every truncated view below is re-sliced from data so the
	// returned wire keeps the fork-style prefix.
	wire := data[dns.MsgPrefixSize:]
	pos := dns.MsgHeaderSize
	questions := int(binary.BigEndian.Uint16(wire[4:6]))
	for range questions {
		off, ok := SkipWireName(wire, pos)
		if !ok || off+4 > len(wire) {
			// Malformed (or incomplete) question — keep only the header,
			// sealed like the success epilogue below.
			return sealTruncation(data, wire[:dns.MsgHeaderSize])
		}
		pos = off + 4 // QTYPE(2) + QCLASS(2)
	}
	questionEnd := pos

	// Scan the RR sections for a trailing OPT (type 41) to preserve.
	var opt []byte
	for pos+10 <= len(wire) {
		off, ok := SkipWireName(wire, pos)
		if !ok || off+10 > len(wire) {
			break
		}
		rrEnd := off + 10 + int(binary.BigEndian.Uint16(wire[off+8:]))
		if rrEnd > len(wire) {
			break
		}
		if binary.BigEndian.Uint16(wire[off:]) == dns.TypeOPT {
			opt = wire[pos:rrEnd] // include the owner name (root label)
		}
		pos = rrEnd
	}

	if questionEnd > len(wire) {
		// Unreachable with a well-formed question loop, but a malformed
		// wire must never panic the serve path.
		return sealTruncation(data, wire[:dns.MsgHeaderSize])
	}
	truncated := wire[:questionEnd]
	if opt != nil {
		truncated = append(truncated, opt...)
	}
	truncated = sealTruncation(data, truncated)
	if opt != nil {
		// sealTruncation zeroed ARCOUNT; the preserved OPT brings it back
		// to 1 (Unpack of a count-less OPT would drop the option echo).
		binary.BigEndian.PutUint16(data[dns.MsgPrefixSize+10:dns.MsgPrefixSize+12], 1)
	}
	return truncated
}

// sealTruncation is the shared truncation epilogue: TC set, every RR
// section count zeroed, and the fork-style envelope rewritten to the
// truncated body length — every TruncateWire exit must produce the
// self-consistent frame the datagram writers send verbatim.
func sealTruncation(data, truncated []byte) []byte {
	truncated[2] |= 0x02
	truncated[6], truncated[7] = 0, 0 // ANCOUNT
	truncated[8], truncated[9] = 0, 0 // NSCOUNT
	// ARCOUNT must reflect what survives: nothing here, or the preserved
	// OPT (count 1) the success path re-sets.  Leaving the stale count on
	// an OPT-less wire (e.g. MX answers with glue in Additional) yields an
	// unparseable response — the fork's Unpack rejects the truncated form
	// outright, breaking the TC retry.
	truncated[10], truncated[11] = 0, 0 // ARCOUNT
	// Rewrite the fork-style envelope: the DTLS/DTLCP frame writer sends the
	// 2-byte prefix on the wire (UDP strips it on write, which is why only
	// the datagram transports ever surfaced this), so a stale prefix makes
	// the peer's frame reader wait for body bytes that never arrive — the
	// pipelined connection stalls until its idle timeout closes it.
	binary.BigEndian.PutUint16(data[:2], uint16(len(truncated))) //nolint:gosec // G115: truncated bare-message length, protocol-bounded
	return data[:dns.MsgPrefixSize+len(truncated)]
}

// FrameDTLSRecord accepts one DTLS/DTLCP record payload — bare (RFC 8094
// §3.3) or RFC 1035 §4.2.2 length-prefixed (a legacy peer) — read at
// buf[dns.MsgPrefixSize:] with n bytes, and returns the fork-style frame
// (prefix + message) Unpack expects: the framed payload already IS the
// frame, a bare payload gets the prefix prepended in place.  Returns nil
// when the payload is too short to carry a DNS message.
func FrameDTLSRecord(buf []byte, n int) []byte {
	if framedDTLSPayload(buf, n) {
		return buf[dns.MsgPrefixSize : dns.MsgPrefixSize+n]
	}
	if n < dns.MsgHeaderSize {
		return nil
	}
	return frameBareDTLS(buf, n)
}

// framedDTLSPayload reports whether the payload read at buf[dns.MsgPrefixSize:]
// carries its own RFC 1035 §4.2.2 length prefix.  It is a heuristic: a bare
// DNS message whose ID equals its own length minus the prefix passes it too.
func framedDTLSPayload(buf []byte, n int) bool {
	return n >= dns.MsgPrefixSize && int(binary.BigEndian.Uint16(buf[dns.MsgPrefixSize:]))+dns.MsgPrefixSize == n
}

// frameBareDTLS prepends the fork-style length prefix to the bare payload in
// place — buf[dns.MsgPrefixSize:] is the message and the reserved bytes in
// front take its length.
func frameBareDTLS(buf []byte, n int) []byte {
	binary.BigEndian.PutUint16(buf[:dns.MsgPrefixSize], uint16(n)) //nolint:gosec // G115: message length, protocol-bounded
	return buf[:dns.MsgPrefixSize+n]
}

// UnpackDTLSRecord frames one DTLS/DTLCP record payload — bare (RFC 8094
// §3.3) or RFC 1035 §4.2.2 length-prefixed (a legacy peer) — read at
// buf[dns.MsgPrefixSize:] with n bytes, and unpacks it into msg; Data is
// detached again.  The frame test is a heuristic: a bare message whose ID
// equals its own length minus the prefix passes it and never unpacks as a
// frame, so a failed framed read is retried as bare — a dropped record cost
// the client its whole query budget (1 query in 65536: the upstream client
// does not retransmit).
func UnpackDTLSRecord(msg *dns.Msg, buf []byte, n int) error {
	frame := FrameDTLSRecord(buf, n)
	if frame == nil {
		return fmt.Errorf("%w: %d bytes", ErrShortDTLSRecord, n)
	}
	msg.Data = frame
	err := msg.Unpack()
	if err != nil && framedDTLSPayload(buf, n) && n >= dns.MsgHeaderSize {
		msg.Data = frameBareDTLS(buf, n)
		err = msg.Unpack()
	}
	msg.Data = nil
	return err
}

// WriteDTLSFrame packs resp and writes it over a datagram-oriented secure
// transport (DTLS / DTLCP).  The fork-style Msg.Data — 2-byte length prefix
// + message — is exactly the DNS frame this transport speaks, so the packed
// bytes are written as-is.  safeMax is the transport payload budget (PMTU
// minus overhead, computed by the caller from config); a response beyond it
// is truncated at the wire level via TruncateWire.  maxLen caps the 16-bit
// frame length.  Returns false only on a write error (the connection is
// unusable); dropped responses return true so the connection keeps serving.
func WriteDTLSFrame(conn net.Conn, resp *dns.Msg, safeMax, maxLen int, label string) bool {
	if resp == nil {
		return true
	}
	wire := resp.Data
	if len(wire) == 0 {
		if err := resp.Pack(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s pack failed: %v", label, err)
			}
			return true
		}
		wire = resp.Data
	}
	if len(wire)-dns.MsgPrefixSize > safeMax {
		wire = TruncateWire(wire)
	}
	if len(wire)-dns.MsgPrefixSize > maxLen {
		if log.IsDebug() {
			log.Debugf("%s response too large (%d bytes)", label, len(wire)-dns.MsgPrefixSize)
		}
		return true
	}

	if _, err := conn.Write(wire); err != nil {
		if log.IsDebug() {
			log.Debugf("%s write failed: %v", label, err)
		}
		return false
	}
	return true
}

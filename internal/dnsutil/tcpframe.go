package dnsutil

import (
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"

	"codeberg.org/miekg/dns"
)

// tcpReadBufPool reuses read buffers for TCP DNS frames up to MaxMsgSize.
var tcpReadBufPool = sync.Pool{New: func() any { b := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize); return &b }}

// ReadTCPMsg reads a DNS message prefixed with a 2-byte big-endian length
// from conn (RFC 1035 §4.2.2).  Shared by server and upstream TLCP/TLS stacks.
//
// The returned Msg.Data is fork-style: the full frame — 2-byte length prefix
// + message body — exactly what this fork's Pack produces and Unpack expects.
//
// The caller MUST set a read deadline on conn before calling this function
// to prevent goroutine leaks on unresponsive peers. See SetReadDeadline.
// A 2-byte length prefix bounds frames at 65535 = dns.MaxMsgSize, so an
// oversized frame is impossible on the wire and needs no explicit check.
func ReadTCPMsg(conn net.Conn) (*dns.Msg, error) {
	if conn == nil {
		return nil, errors.New("dns: nil connection")
	}
	bufPtr, ok := tcpReadBufPool.Get().(*[]byte)
	if !ok {
		b := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize)
		bufPtr = &b
	}
	defer tcpReadBufPool.Put(bufPtr)
	buf := (*bufPtr)[:dns.MsgPrefixSize]
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	length := int(buf[0])<<8 | int(buf[1])
	buf = (*bufPtr)[:dns.MsgPrefixSize+length]
	if _, err := io.ReadFull(conn, buf[dns.MsgPrefixSize:]); err != nil {
		return nil, err
	}
	msg := new(dns.Msg)
	msg.Data = buf
	if err := msg.Unpack(); err != nil {
		return nil, err
	}
	msg.Data = slices.Clone(msg.Data) // detach from pool buffer before deferred Put
	return msg, nil
}

// PackStreamFrame packs resp as a stream frame (2-byte length prefix + wire,
// RFC 1035 §4.2.2).  dst must be a caller-provided buffer (typically a pooled
// frame buffer); the packed path serializes straight into dst.
//
// The fork-style Msg.Data — length prefix + body — IS the stream frame, so a
// pre-packed resp (Data populated, RR sections nil — the cache-hit
// direct-send path) is used verbatim: copied into dst when it fits, returned
// as the frame otherwise.  resp.Data is cleared once its wire has been placed,
// except for pre-packed wires, which their owner (the cache entry's per-Get
// buffer) releases via Message.Put.
//
// aliased reports whether frame is backed by dst; the caller keeps dst
// (or returns it to its pool) after the frame's write completes.  A wire
// beyond dst's capacity is returned as-is (backed by resp's own buffer).
// ok=false on pack error or a wire that the 16-bit prefix cannot represent.
func PackStreamFrame(dst []byte, resp *dns.Msg) (frame []byte, aliased, ok bool) {
	wire := resp.Data
	if len(wire) == 0 {
		// Pack into dst's spare capacity — the packed fork-style wire
		// (prefix + body) is exactly the frame.  Pack reuses the capacity
		// when the message fits; when dst is too small it allocates its own
		// buffer (detected below by the capacity comparison).
		resp.Data = dst[:0:cap(dst)]
		if err := resp.Pack(); err != nil {
			resp.Data = nil
			return nil, false, false
		}
		wire = resp.Data
		resp.Data = nil
		if len(wire)-dns.MsgPrefixSize > dns.MaxMsgSize {
			return nil, false, false
		}
		return wire, cap(wire) == cap(dst), true
	}
	if len(wire)-dns.MsgPrefixSize > dns.MaxMsgSize {
		return nil, false, false
	}
	if len(wire) > cap(dst) {
		// Pre-packed wire already is the frame — return it as-is; its owner
		// (the cache entry's per-Get buffer) manages the lifetime.
		return wire, false, true
	}
	frame = dst[:len(wire)]
	copy(frame, wire)
	return frame, true, true
}

// WriteTCPMsgSegmented writes a DNS stream frame to conn, optionally
// splitting the write into multiple segments to hinder DPI-based domain
// matching.  msg must be a full fork-style frame — 2-byte length prefix +
// payload (i.e. a packed Msg.Data) — the first segment includes the prefix.
//
// When segSize is 0 or >= the payload length, the entire frame is written in
// a single Write call.
//
// When segSize > 0, each segment's payload size is randomly chosen from
// [1, segSize] to avoid fingerprinting (a fixed size like 1B is a DPI
// signature).
func WriteTCPMsgSegmented(conn net.Conn, msg []byte, segSize int) (int, error) {
	if conn == nil {
		return 0, errors.New("dns: nil connection")
	}
	if segSize <= 0 || segSize >= len(msg)-dns.MsgPrefixSize {
		return conn.Write(msg)
	}

	totalWritten := 0
	firstSeg := true
	for totalWritten < len(msg) {
		// Random payload size in [1, segSize] to avoid fingerprinting.
		n := 1 + rand.IntN(segSize) //nolint:gosec // G404: TCP segmentation jitter — not cryptographic
		var end int
		if firstSeg {
			end = totalWritten + dns.MsgPrefixSize + n // first segment includes 2B length prefix
			firstSeg = false
		} else {
			end = totalWritten + n
		}
		if end > len(msg) {
			end = len(msg)
		}

		written, err := conn.Write(msg[totalWritten:end])
		if written == 0 && err == nil {
			return totalWritten, errors.New("dns: zero-byte write without error — possible infinite loop")
		}
		totalWritten += written
		if err != nil {
			return totalWritten, err
		}

	}
	return totalWritten, nil
}

// WriteTCPMsg writes a DNS message to conn with a 2-byte big-endian length
// prefix (RFC 1035 §4.2.2) in a single write (RFC 7766 §8).  The fork-style
// packed Msg.Data already carries the length prefix, so the packed bytes are
// written as-is.
// Callers must serialize access to conn — concurrent calls on the same
// net.Conn will interleave frames and corrupt the TCP stream. Use a
// per-connection sync.Mutex or equivalent.
func WriteTCPMsg(conn net.Conn, msg *dns.Msg) error {
	if conn == nil {
		return errors.New("dns: nil connection")
	}
	if err := msg.Pack(); err != nil {
		return err
	}
	// RFC 1035 §2.3.4: a DNS message is at most 65535 bytes on the wire —
	// a longer payload cannot be represented by the length prefix and would
	// silently wrap.
	if len(msg.Data)-dns.MsgPrefixSize > dns.MaxMsgSize {
		return errors.New("dns: message exceeds 65535-byte TCP limit")
	}
	_, err := conn.Write(msg.Data)
	return err
}

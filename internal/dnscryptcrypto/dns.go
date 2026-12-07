package dnscryptcrypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Normalize truncates the DNS response if it exceeds the client's EDNS buffer
// size or the DNSCrypt UDP wire budget.  Following RFC 2181 §9, truncated
// responses must have TC=1 and empty Answer/Ns/Extra sections — the client MUST
// retry over TCP.
//
// maxWireLen is the UDP anti-amplification budget — the encrypted response on the
// wire MUST NOT exceed this value (§5.4.6).  Zero means unlimited (TCP).
func Normalize(proto string, req, res *dns.Msg, maxWireLen int) {
	var size int
	if maxWireLen > 0 {
		// UDP DNSCrypt: the wire budget is the binding constraint — the
		// encrypted response MUST NOT exceed the query size (§5.4.6).  EDNS
		// buffer is irrelevant because the DNS payload is encrypted.
		// Use PQ overhead (51 bytes) as the safe upper bound; classical
		// encrypt() will handle the precise 48-byte check internally.
		size = maxWireLen - MinResponseOverhead(XWingPQ)
	} else {
		size = DNSSize(proto, req)
		size -= EDNSSize
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
	}
	if res.Len() > size {
		dnsutil.Truncate(res)
	}
}

// DNSSize returns the buffer size advertised in the request's OPT record.
// The codeberg.org/miekg/dns fork stores the EDNS UDP payload size in
// Msg.UDPSize and generates the OPT pseudo-record during Pack().  After
// Unpack(), the OPT fields are merged back into the Msg header — Extra
// typically does not contain an explicit OPT record.  We read UDPSize
// first, falling back to the Extra scan for compatibility.
func DNSSize(proto string, r *dns.Msg) int {
	size := r.UDPSize
	if size == 0 {
		size = dns.MinMsgSize
	}
	for _, extra := range r.Extra {
		if opt, ok := extra.(*dns.OPT); ok {
			size = opt.Hdr.Class
			break
		}
	}
	if !strings.EqualFold(proto, "udp") {
		return dns.MaxMsgSize
	}
	if size < dns.MinMsgSize {
		return dns.MinMsgSize
	}
	return int(size)
}

// ReadPrefixed reads a length-prefixed DNS message from conn.
//
// The caller MUST set a read deadline on conn before calling this function
// to prevent goroutine leaks on unresponsive peers.
func ReadPrefixed(conn net.Conn) (b []byte, err error) {
	if conn == nil {
		return nil, errors.New("dnscrypt: nil connection")
	}
	var l [2]byte
	_, err = io.ReadFull(conn, l[:])
	if err != nil {
		return nil, fmt.Errorf("reading msg len: %w", err)
	}
	packetLen := binary.BigEndian.Uint16(l[:])
	if packetLen > dns.MaxMsgSize {
		return nil, ErrQueryTooLarge
	}
	if packetLen == 0 {
		return nil, ErrQueryTooLarge
	}
	buf := make([]byte, packetLen)
	_, err = io.ReadFull(conn, buf)
	if err != nil {
		return nil, fmt.Errorf("reading full message: %w", err)
	}
	return buf, nil
}

// WritePrefixed writes a DNS message with a 2-byte length prefix.
//
// The caller MUST set a write deadline on conn before calling this function
// to prevent goroutine leaks on unresponsive peers.
func WritePrefixed(b []byte, conn net.Conn) (err error) {
	if conn == nil {
		return errors.New("dnscrypt: nil connection")
	}
	var l [2]byte
	if len(b) > dns.MaxMsgSize {
		// The 16-bit prefix cannot represent the length — a wrapped length
		// would corrupt the frame.
		return ErrQueryTooLarge
	}
	binary.BigEndian.PutUint16(l[:], uint16(len(b))) //nolint:gosec // G115: bounded by the MaxMsgSize check above
	_, err = (&net.Buffers{l[:], b}).WriteTo(conn)
	if err != nil {
		return fmt.Errorf("writing to connection: %w", err)
	}
	return nil
}

package server

import (
	"encoding/binary"
	"fmt"
	"net"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// handleDNSRequest is the protocol bridge for the hand-rolled plain UDP
// listener in server/protocol/plain: it extracts the client IP and delegates
// to the handler.  (TCP is served by the hand-rolled pipelining listener in
// the same package.)
func (s *Server) handleDNSRequest(w dns.ResponseWriter, req *dns.Msg) {
	defer zdnsutil.HandlePanic("DNS request processing")

	select {
	case <-s.ctx.Done():
		return
	default:
	}

	clientIP := net.ParseIP(dnsutil.RemoteIP(w))

	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, Protocol: config.ProtoUDP})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response != nil {
		// Pre-packed responses (cache hits without EDNS modification) already
		// carry Data and skip the pack.
		if len(response.Data) == 0 {
			if err := packSafe(response); err != nil {
				// RemoteAddr().String() allocates — gate it.
				if log.IsDebug() {
					log.Debugf("SERVER: UDP pack failed for %s: %v", w.RemoteAddr().String(), err)
				}
				pool.DefaultMessage.Put(response)
				return
			}
		}

		// RFC 2181 §9: if the response exceeds the client's EDNS buffer,
		// truncate and set TC so the client retries over TCP.  Use the real
		// wire length — Msg.Len() computes the uncompressed size from RR
		// fields, which are nil for pre-packed responses.
		// RFC 9715 R3: cap the response at the recommended 1400-byte
		// maximum DNS/UDP payload (MTU 1500 minus IP/UDP headers, allowing
		// for tunnel overhead) — larger responses get truncated (TC=1) and
		// the client retries over TCP, avoiding IP fragmentation.
		udpSize := min(max(req.UDPSize, dns.MinMsgSize), config.DefaultMaxUDPResponseSize)
		if len(response.Data)-dns.MsgPrefixSize > int(udpSize) {
			// Wire-level staged truncation (RFC 2181 §9 + RFC 9715 R3): TC
			// only when an RRset REQUIRED for the response doesn't fit —
			// the additional and authority sections are dropped first (TC
			// stays clear); the TC fallback keeps header + question (+ OPT)
			// so EDE inside the preserved OPT is kept (RFC 8914 §3's EDE
			// goes before answer data by construction).  No Unpack/Pack
			// round-trip — pre-packed cache wires stay pre-packed.
			response.Data = truncateWireStaged(response.Data, int(udpSize))
			response.Truncated = response.Data[dns.MsgPrefixSize+2]&0x02 != 0
		}

		// Use WriteTo, not w.Write(response.Data).
		// WriteTo detects the underlying *net.UDPConn and calls
		// WriteMsgUDP(data, oob, clientAddr) — required because the
		// UDP socket is unconnected (ListenUDP, not DialUDP).
		// w.Write() would fail with "destination address required".
		if _, err := response.WriteTo(w); err != nil {
			if log.IsDebug() { // RemoteAddr().String() allocates — gate it
				log.Debugf("SERVER: UDP write failed for %s: %v", w.RemoteAddr().String(), err)
			}
		}
		pool.DefaultMessage.Put(response)
	}
}

// truncateWire shrinks a packed response to header + question (+ trailing
// OPT) with TC set — see dnsutil.TruncateWire for the semantics (OPT
// preserved per RFC 6891 §6.2.5 so EDE inside it survives).
func truncateWire(wire []byte) []byte {
	return zdnsutil.TruncateWire(wire)
}

// truncateWireStaged shrinks an over-budget packed response by dropping
// non-required sections first (RFC 2181 §9: the TC bit "should not be set
// merely because some extra information could have been included"): the
// additional section goes first — the OPT/EDE inside it is dropped before
// answer data (RFC 8914 §3) — then the authority section, each attempt
// re-checked against the budget with TC clear.  Only when even the answer
// section cannot fit does it fall back to truncateWire (TC=1, header +
// question + OPT).  wire is fork-style Msg.Data (2-byte prefix + message).
// Cutting whole sections cannot orphan compression pointers: RFC 1035 §4.1.4
// pointers only point backward, so every remaining name still resolves
// within the kept prefix.
func truncateWireStaged(data []byte, budget int) []byte {
	if len(data) < dns.MsgPrefixSize+dns.MsgHeaderSize {
		return zdnsutil.TruncateWire(data)
	}
	// Caller contract is "called only over budget"; stay byte-neutral below it.
	if len(data)-dns.MsgPrefixSize <= budget {
		return data
	}
	// Walk the bare message behind the prefix — SkipWireName consumes bare
	// wire.  Every staged view below is re-sliced from data so the returned
	// wire keeps the fork-style prefix.
	wire := data[dns.MsgPrefixSize:]
	pos := dns.MsgHeaderSize
	questions := int(binary.BigEndian.Uint16(wire[4:6]))
	for range questions {
		off, ok := zdnsutil.SkipWireName(wire, pos)
		if !ok || off+4 > len(wire) {
			// Malformed (or incomplete) question — the TC fallback owns the
			// wire from here.
			return zdnsutil.TruncateWire(data)
		}
		pos = off + 4 // QTYPE(2) + QCLASS(2)
	}
	// Section boundaries from the counts — wire order is answer, authority,
	// additional (RFC 1035 §4.1).
	ansStart := pos
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	nsStart, ok := skipWireRRs(wire, ansStart, anCount)
	if ok {
		var addStart int
		addStart, ok = skipWireRRs(wire, nsStart, nsCount)
		if ok {
			if _, ok = skipWireRRs(wire, addStart, int(binary.BigEndian.Uint16(wire[10:12]))); ok {
				// Bare lengths: budget counts the message behind the prefix.
				if addStart <= budget {
					return cutWireSections(data, addStart, anCount, nsCount, 0)
				}
				if nsStart <= budget {
					return cutWireSections(data, nsStart, anCount, 0, 0)
				}
			}
		}
	}
	return zdnsutil.TruncateWire(data) // malformed or answer itself over budget — TC path
}

// cutWireSections produces the staged view of data keeping everything
// before keepStart with the RR counts for answer, authority and additional
// set to the given values, and the fork-style envelope length rewritten.
func cutWireSections(data []byte, keepStart, an, ns, ar int) []byte {
	h := data[dns.MsgPrefixSize : dns.MsgPrefixSize+dns.MsgHeaderSize]
	binary.BigEndian.PutUint16(h[6:8], uint16(an))   //nolint:gosec // G115: RR counts, protocol-bounded uint16
	binary.BigEndian.PutUint16(h[8:10], uint16(ns))  //nolint:gosec // G115: RR counts, protocol-bounded uint16
	binary.BigEndian.PutUint16(h[10:12], uint16(ar)) //nolint:gosec // G115: RR counts, protocol-bounded uint16
	//nolint:gosec // G115: staged bare-message length, protocol-bounded
	binary.BigEndian.PutUint16(data[:2], uint16(keepStart))
	return data[:dns.MsgPrefixSize+keepStart]
}

// skipWireRRs walks count RRs on the bare wire from pos and returns the
// offset past the last one; ok=false on any malformed or incomplete RR.
func skipWireRRs(wire []byte, pos, count int) (int, bool) {
	for range count {
		off, ok := zdnsutil.SkipWireName(wire, pos)
		if !ok || off+10 > len(wire) {
			return 0, false
		}
		end := off + 10 + int(binary.BigEndian.Uint16(wire[off+8:])) // RDLENGTH
		if end > len(wire) {
			return 0, false
		}
		pos = end
	}
	return pos, true
}

// packSafe calls msg.Pack() and recovers from any panic, returning it as an
// error so the caller can handle it gracefully (e.g. send SERVFAIL) instead
// of crashing the request goroutine.
func packSafe(msg *dns.Msg) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
			zdnsutil.LogPanic("pack", r)
		}
	}()
	return msg.Pack()
}

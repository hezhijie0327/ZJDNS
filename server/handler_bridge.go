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

	clientIP := remoteClientIP(w)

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
				// A dropped answer makes the client retransmit to its
				// timeout — answer with a header-only SERVFAIL built from
				// the request (hand-built wire; the pack failure cannot
				// recurse).  packSafe's doc promises exactly this.
				servfail := servfailWire(req)
				if _, err := servfail.WriteTo(w); err != nil && log.IsDebug() {
					log.Debugf("SERVER: UDP SERVFAIL write for %s failed: %v", w.RemoteAddr().String(), err)
				}
				pool.DefaultMessage.Put(servfail)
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

// remoteClientIP extracts the client IP from the writer's typed address.
// The string form (dnsutil.RemoteIP → net.ParseIP) round-trips the address
// through two allocations on a path that runs for every datagram; the typed
// address already carries the IP.  Exotic writers fall back to the string
// parse.  The returned IP aliases the writer's address (read-only
// downstream: ACL, zone tags, journal).
func remoteClientIP(w dns.ResponseWriter) net.IP {
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		return a.IP
	case *net.TCPAddr:
		return a.IP
	}
	return net.ParseIP(dnsutil.RemoteIP(w))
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
				// RFC 6891 §6.1.1: a responder MUST include an OPT in its
				// response to an OPT-carrying request — even a truncated
				// one.  The plain section cuts below drop the OPT (the ECS
				// scope echo, EDE and cookie options ride inside it), so
				// each cut has an OPT-preserving sibling checked FIRST:
				// the OPT sits after the glue records being dropped, so
				// splicing it in costs optLen extra bytes — when the budget
				// covers that, keep the OPT at the same section granularity.
				// When neither OPT-preserving view fits, the OPT-less cuts
				// stay OFF: serving more answer bytes without the OPT
				// violates the MUST — the TC fallback keeps it (§6.2.5).
				if optStart, optEnd, hasOpt := lastWireOPT(wire, addStart); hasOpt {
					// Authority + OPT, glue dropped (ARCOUNT=1).
					if addStart+optEnd-optStart <= budget {
						return cutKeepingOPT(data, addStart, optStart, optEnd, anCount, nsCount)
					}
					// Answer + OPT, authority and glue dropped.
					if nsStart+optEnd-optStart <= budget {
						return cutKeepingOPT(data, nsStart, optStart, optEnd, anCount, 0)
					}
					// header+question+OPT, TC=1 (the helper's documented shape).
					return zdnsutil.TruncateWire(data)
				}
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

// lastWireOPT walks the additional section from its start and reports the
// byte range of the last OPT RR (type 0x29) on the bare wire; ok=false when
// no OPT is present or any RR is malformed.
func lastWireOPT(wire []byte, addStart int) (optStart, optEnd int, ok bool) {
	optStart, optEnd = -1, -1
	pos := addStart
	for pos < len(wire) {
		off, ok := zdnsutil.SkipWireName(wire, pos)
		if !ok || off+10 > len(wire) {
			return 0, 0, false
		}
		end := off + 10 + int(binary.BigEndian.Uint16(wire[off+8:])) // RDLENGTH
		if end > len(wire) {
			return 0, 0, false
		}
		if binary.BigEndian.Uint16(wire[off:]) == 0x29 {
			optStart, optEnd = pos, end
		}
		pos = end
	}
	if optStart < 0 {
		return 0, 0, false
	}
	return optStart, optEnd, true
}

// cutKeepingOPT builds the truncation view that drops the additional section
// but keeps its OPT record: the OPT bytes are spliced in as the section's
// sole RR (ARCOUNT=1).  Unlike cutWireSections this moves bytes (the OPT
// sits after the records being cut), so it copies once — the over-budget
// path is off the hot loop.
func cutKeepingOPT(data []byte, nsStart, optStart, optEnd, an, ns int) []byte { //nolint:gosec // G115: wire offsets, protocol-bounded
	optLen := optEnd - optStart
	out := make([]byte, 0, dns.MsgPrefixSize+nsStart+optLen)
	out = append(out, data[:dns.MsgPrefixSize+nsStart]...)
	out = append(out, data[dns.MsgPrefixSize+optStart:dns.MsgPrefixSize+optEnd]...)
	h := out[dns.MsgPrefixSize : dns.MsgPrefixSize+dns.MsgHeaderSize]
	binary.BigEndian.PutUint16(h[6:8], uint16(an))  //nolint:gosec // G115: RR counts, protocol-bounded uint16
	binary.BigEndian.PutUint16(h[8:10], uint16(ns)) //nolint:gosec // G115: RR counts, protocol-bounded uint16
	binary.BigEndian.PutUint16(h[10:12], 1)
	//nolint:gosec // G115: staged bare-message length, protocol-bounded
	binary.BigEndian.PutUint16(out[:2], uint16(nsStart+optLen))
	return out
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

// servfailWire builds a header-only SERVFAIL from the request: ID, QR=1,
// opcode and RD echoed, RCODE=SERVFAIL, no sections.  The wire is
// hand-built (fork-style prefix + header) so a response whose own Pack
// panicked can still be answered.
func servfailWire(req *dns.Msg) *dns.Msg {
	m := pool.DefaultMessage.Get()
	m.ID = req.ID
	m.Response = true
	m.Opcode = req.Opcode
	m.RecursionDesired = req.RecursionDesired
	m.Rcode = dns.RcodeServerFailure
	m.Data = make([]byte, dns.MsgPrefixSize+dns.MsgHeaderSize)
	h := m.Data[dns.MsgPrefixSize:]
	binary.BigEndian.PutUint16(h, m.ID)
	bits := uint16(0x8000) | uint16(req.Opcode&0xF)<<11 // QR=1, opcode echoed
	if req.RecursionDesired {
		bits |= 0x0100
	}
	bits |= uint16(dns.RcodeServerFailure & 0xF)
	binary.BigEndian.PutUint16(h[2:], bits)
	//nolint:gosec // G115: header-only wire, constant size
	binary.BigEndian.PutUint16(m.Data, dns.MsgHeaderSize)
	return m
}

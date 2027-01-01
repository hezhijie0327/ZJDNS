package server

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ipOnlyWriter is a minimal dns.ResponseWriter whose only meaningful method
// is RemoteAddr — the remoteClientIP probe.
type ipOnlyWriter struct {
	dns.ResponseWriter
	remote net.Addr
}

func (w *ipOnlyWriter) RemoteAddr() net.Addr { return w.remote }

func TestTruncateWire(t *testing.T) {
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	msg := new(dns.Msg)
	zdnsutil.SetReply(msg, req)
	msg.RecursionAvailable = true
	for range 10 {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2.1"),
		})
	}
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}

	truncated := zdnsutil.TruncateWire(msg.Data)

	// TC bit set (flags byte 2, bit 0x02).
	if truncated[dns.MsgPrefixSize+2]&0x02 == 0 {
		t.Error("TC bit not set")
	}
	// QR/opcode/flags otherwise preserved.
	if truncated[dns.MsgPrefixSize+2]&0x80 == 0 {
		t.Error("QR bit lost")
	}
	// RR counts zeroed.
	if an, ns, ar := binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+6:dns.MsgPrefixSize+8]), binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+8:dns.MsgPrefixSize+10]), binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+10:dns.MsgPrefixSize+12]); an != 0 || ns != 0 || ar != 0 {
		t.Errorf("RR counts = %d/%d/%d, want 0/0/0", an, ns, ar)
	}
	// Question preserved.
	if qd := binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+4 : dns.MsgPrefixSize+6]); qd != 1 {
		t.Errorf("QDCOUNT = %d, want 1", qd)
	}
	if len(truncated) < dns.MsgPrefixSize+dns.MsgHeaderSize+len("example.com.")+4 {
		t.Error("question section missing from truncated wire")
	}
	// RD flag preserved (echoed from the request).
	if truncated[dns.MsgPrefixSize+2]&0x01 == 0 {
		t.Error("RD bit lost")
	}
}

// TestTruncateWire_KeepsOPT verifies the OPT record survives truncation
// (RFC 6891 §6.2.5) with ARCOUNT adjusted.
func TestTruncateWire_KeepsOPT(t *testing.T) {
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	msg := new(dns.Msg)
	zdnsutil.SetReply(msg, req)
	msg.RecursionAvailable = true
	msg.UDPSize = 1232
	msg.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	// Force an OPT into the additional section via a pseudo option.
	msg.Pseudo = append(msg.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError})
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}

	truncated := zdnsutil.TruncateWire(msg.Data)

	if ar := binary.BigEndian.Uint16(truncated[dns.MsgPrefixSize+10 : dns.MsgPrefixSize+12]); ar != 1 {
		t.Errorf("ARCOUNT = %d, want 1 (OPT preserved)", ar)
	}
	// Walk the additional section: must contain exactly one OPT.  The walk
	// runs on the bare message behind Msg.Data's 2-byte length prefix.
	body := truncated[dns.MsgPrefixSize:]
	pos := dns.MsgHeaderSize
	questions := int(binary.BigEndian.Uint16(body[4:6]))
	for range questions {
		off, ok := zdnsutil.SkipWireName(body, pos)
		if !ok {
			t.Fatal("malformed question in truncated wire")
		}
		pos = off + 4
	}
	foundOPT := false
	for pos+10 <= len(body) {
		off, ok := zdnsutil.SkipWireName(body, pos)
		if !ok {
			break
		}
		typ := binary.BigEndian.Uint16(body[off:])
		rrEnd := off + 10 + int(binary.BigEndian.Uint16(body[off+8:]))
		if typ == dns.TypeOPT {
			foundOPT = true
		}
		pos = rrEnd
	}
	if !foundOPT {
		t.Error("OPT record not preserved in truncated wire")
	}
}

// TestTruncateWire_Malformed verifies defensive handling of short wires.
func TestTruncateWire_Malformed(t *testing.T) {
	if got := zdnsutil.TruncateWire(nil); got != nil {
		t.Error("nil wire must stay nil")
	}
	short := []byte{0, 1, 2, 3}
	if got := zdnsutil.TruncateWire(short); len(got) != len(short) {
		t.Errorf("short wire changed length: %d → %d", len(short), len(got))
	}
}

// stagedMsg packs a response with one A answer, one SOA authority and n A
// additional records; the Additional-less twin is returned too (its bare
// length is exactly the additional section's start offset).
func stagedMsg(t *testing.T, id uint16, add int) (full, base []byte) {
	t.Helper()
	build := func(extra int) *dns.Msg {
		msg := new(dns.Msg)
		req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
		req.ID = id
		zdnsutil.SetReply(msg, req)
		msg.RecursionAvailable = true
		msg.Answer = []dns.RR{&dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2.1"),
		}}
		msg.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Ns:  "ns1.example.com.", Mbox: "host.example.com.", Serial: 1, Refresh: 7200, Retry: 3600, Expire: 1209600, Minttl: 300,
		}}
		for i := range extra {
			msg.Extra = append(msg.Extra, &dns.A{
				Hdr:  dns.Header{Name: "host.example.com.", TTL: 300, Class: dns.ClassINET},
				Addr: netip.MustParseAddr("192.0.2." + strconv.Itoa(10+i)),
			})
		}
		return msg
	}
	fullMsg := build(add)
	if err := fullMsg.Pack(); err != nil {
		t.Fatal(err)
	}
	baseMsg := build(0)
	if err := baseMsg.Pack(); err != nil {
		t.Fatal(err)
	}
	return fullMsg.Data, baseMsg.Data
}

// stagedCounts reads the RR counts of a fork-style wire.
func stagedCounts(wire []byte) (an, ns, ar int) {
	body := wire[dns.MsgPrefixSize:]
	return int(binary.BigEndian.Uint16(body[6:8])), int(binary.BigEndian.Uint16(body[8:10])), int(binary.BigEndian.Uint16(body[10:12]))
}

// TestTruncateWireStaged_DropsAdditionalBeforeTC pins RFC 2181 §9: when only
// the ADDITIONAL section overflows the budget, it is dropped with TC clear
// and answer/authority preserved — no whole-packet TC truncation.
func TestTruncateWireStaged_DropsAdditionalBeforeTC(t *testing.T) {
	full, base := stagedMsg(t, 0xBEEF, 4)
	budget := len(base) - dns.MsgPrefixSize // question + answer + authority

	staged := truncateWireStaged(full, budget)

	if staged[dns.MsgPrefixSize+2]&0x02 != 0 {
		t.Error("TC bit set — additional-only overflow must not truncate (RFC 2181 §9)")
	}
	if an, ns, ar := stagedCounts(staged); an != 1 || ns != 1 || ar != 0 {
		t.Fatalf("RR counts = %d/%d/%d, want 1/1/0", an, ns, ar)
	}
	parsed := new(dns.Msg)
	parsed.Data = bytes.Clone(staged)
	if err := parsed.Unpack(); err != nil {
		t.Fatalf("staged wire does not parse: %v", err)
	}
	if len(parsed.Answer) != 1 || len(parsed.Ns) != 1 || len(parsed.Extra) != 0 {
		t.Fatalf("sections = %d/%d/%d, want 1/1/0", len(parsed.Answer), len(parsed.Ns), len(parsed.Extra))
	}
	if len(staged) >= len(full) {
		t.Error("staged wire is not smaller than the input")
	}
}

// TestTruncateWireStaged_DropsAuthorityWhenNeeded pins the second stage:
// when answer+authority still overflows the budget, authority goes too —
// answer kept, TC clear.
func TestTruncateWireStaged_DropsAuthorityWhenNeeded(t *testing.T) {
	full, base := stagedMsg(t, 0xBEEF, 4)
	budget := len(base) - dns.MsgPrefixSize - 10 // one answer no longer fits either

	staged := truncateWireStaged(full, budget)

	if staged[dns.MsgPrefixSize+2]&0x02 != 0 {
		t.Error("TC bit set — dropping authority suffices, TC must stay clear")
	}
	if an, ns, ar := stagedCounts(staged); an != 1 || ns != 0 || ar != 0 {
		t.Fatalf("RR counts = %d/%d/%d, want 1/0/0", an, ns, ar)
	}
	parsed := new(dns.Msg)
	parsed.Data = bytes.Clone(staged)
	if err := parsed.Unpack(); err != nil {
		t.Fatalf("staged wire does not parse: %v", err)
	}
	if len(parsed.Answer) != 1 || len(parsed.Ns) != 0 {
		t.Fatalf("sections = %d/%d, want 1/0", len(parsed.Answer), len(parsed.Ns))
	}
}

// TestTruncateWireStaged_AnswerOverflowFallsBackToTC pins the fallback:
// when even the answer cannot fit, the TC path truncates to header +
// question (+ OPT) exactly as before (RFC 2181 §9).
func TestTruncateWireStaged_AnswerOverflowFallsBackToTC(t *testing.T) {
	full, _ := stagedMsg(t, 0xBEEF, 4)

	staged := truncateWireStaged(full, dns.MsgHeaderSize+len("example.com.")+4-1) // question alone barely doesn't fit

	if staged[dns.MsgPrefixSize+2]&0x02 == 0 {
		t.Error("TC bit not set on the answer-overflow fallback")
	}
	if an, ns, ar := stagedCounts(staged); an != 0 || ns != 0 || ar != 0 {
		t.Fatalf("RR counts = %d/%d/%d, want 0/0/0", an, ns, ar)
	}
}

// TestTruncateWireStaged_UnderBudgetUnchanged pins the caller contract: a
// wire already within the budget passes through byte-for-byte.
func TestTruncateWireStaged_UnderBudgetUnchanged(t *testing.T) {
	full, _ := stagedMsg(t, 0xBEEF, 4)

	staged := truncateWireStaged(full, len(full)-dns.MsgPrefixSize)
	if !bytes.Equal(staged, full) {
		t.Error("under-budget wire was modified")
	}
}

// TestTruncateWireStaged_KeepsOPTWhenItFits pins the R1 P2 fix (RFC 6891
// §6.1.1): when the additional section is cut for budget, the OPT record
// must survive — a response to an OPT-carrying request without an OPT
// strips the ECS scope echo and EDE the client needs.  The OPT is spliced
// in as the section's sole record (ARCOUNT=1).
func TestTruncateWireStaged_KeepsOPTWhenItFits(t *testing.T) {
	msg := new(dns.Msg)
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF
	zdnsutil.SetReply(msg, req)
	msg.RecursionAvailable = true
	msg.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	msg.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Ns:  "ns1.example.com.", Mbox: "host.example.com.", Serial: 1, Refresh: 7200, Retry: 3600, Expire: 1209600, Minttl: 300,
	}}
	// Additional: three A glue records, then the OPT carrying a scope echo
	// (msg.Pseudo materialises the OPT at pack time).
	for i := range 3 {
		msg.Extra = append(msg.Extra, &dns.A{
			Hdr:  dns.Header{Name: "host.example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2." + strconv.Itoa(10+i)),
		})
	}
	msg.Pseudo = append(msg.Pseudo, &dns.SUBNET{
		Family: 1, Netmask: 24, Scope: 24, Address: netip.MustParseAddr("192.0.2.0"),
	})
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	full := msg.Data

	// The OPT rung trades the authority section for the OPT: the budget
	// fits question+answer+OPT but not answer+authority and not the full
	// additional section.  Section boundaries walk the same RR steps the
	// production helper takes.
	wire := full[dns.MsgPrefixSize:]
	ansStart, _ := zdnsutil.SkipWireName(wire, dns.MsgHeaderSize)
	ansStart += 4                               // QTYPE + QCLASS
	ansEnd, _ := skipWireRRs(wire, ansStart, 1) // one answer RR
	addStart, _ := skipWireRRs(wire, ansEnd, 1) // one authority RR
	optStart, optEnd, ok := lastWireOPT(wire, addStart)
	if !ok {
		t.Fatal("test wire carries no OPT — helper contract broken")
	}
	budget := ansEnd + (optEnd - optStart)
	if budget >= addStart {
		t.Fatalf("test budget %d does not pin the OPT rung (addStart=%d)", budget, addStart)
	}
	staged := truncateWireStaged(full, budget)

	an, ns, ar := stagedCounts(staged)
	if an != 1 || ns != 0 || ar != 1 {
		t.Fatalf("RR counts = %d/%d/%d, want 1/0/1 (authority traded for the OPT)", an, ns, ar)
	}
	parsed := new(dns.Msg)
	parsed.Data = bytes.Clone(staged)
	if err := parsed.Unpack(); err != nil {
		t.Fatalf("staged wire does not parse: %v", err)
	}
	// This fork folds the OPT into Pseudo on Unpack — its presence shows
	// as a non-zero UDPSize (set only when an OPT was present).
	if parsed.UDPSize == 0 || len(parsed.Extra) != 0 {
		t.Fatalf("OPT did not survive as the sole additional RR: extra=%d udpsize=%d", len(parsed.Extra), parsed.UDPSize)
	}
	if len(staged) >= len(full) {
		t.Error("staged wire is not smaller than the input")
	}
}

// TestRemoteClientIP_TypedAddresses pins the hot-path extraction: typed
// addresses are read directly (zero allocations — the string round-trip
// allocated twice per query), exotic writers fall back to the string parse.
func TestRemoteClientIP_TypedAddresses(t *testing.T) {
	cases := []struct {
		name   string
		remote net.Addr
		want   string
		allocs bool
	}{
		{"udp", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 5300}, "192.0.2.7", false},
		{"tcp", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 8), Port: 5300}, "192.0.2.8", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := &ipOnlyWriter{remote: tc.remote}
			if got := remoteClientIP(w).String(); got != tc.want {
				t.Fatalf("remoteClientIP = %s, want %s", got, tc.want)
			}
			if allocs := testing.AllocsPerRun(100, func() { _ = remoteClientIP(w) }); allocs != 0 {
				t.Fatalf("remoteClientIP allocated %.0f times for a typed address, want 0", allocs)
			}
		})
	}
}

// TestServfailWire pins the header-only SERVFAIL wire built on pack failure
// (A6-13): ID, QR=1, opcode and RD echoed from the request, RCODE=SERVFAIL,
// no sections — a dropped answer would make the client retransmit to its
// timeout instead of learning the server failed.
func TestServfailWire(t *testing.T) {
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0x1234
	req.RecursionDesired = true
	if err := req.Pack(); err != nil {
		t.Fatal(err)
	}

	m := servfailWire(req)
	if len(m.Data) < dns.MsgPrefixSize+dns.MsgHeaderSize {
		t.Fatalf("servfail wire = %d bytes, want prefix + header", len(m.Data))
	}
	h := m.Data[dns.MsgPrefixSize:]
	if got := binary.BigEndian.Uint16(h); got != 0x1234 {
		t.Errorf("ID = %x, want echoed 0x1234", got)
	}
	bits := binary.BigEndian.Uint16(h[2:])
	if bits&0x8000 == 0 {
		t.Errorf("QR not set")
	}
	if got := (bits >> 11) & 0xF; got != uint16(dns.OpcodeQuery) {
		t.Errorf("opcode = %d, want echoed %d", got, dns.OpcodeQuery)
	}
	if bits&0x0100 == 0 {
		t.Errorf("RD not echoed")
	}
	if got := bits & 0xF; got != uint16(dns.RcodeServerFailure) {
		t.Errorf("rcode = %d, want SERVFAIL (%d)", got, dns.RcodeServerFailure)
	}
	if qd := binary.BigEndian.Uint16(h[4:6]); qd != 0 {
		t.Errorf("QDCOUNT = %d, want 0 (header only)", qd)
	}
	// The wire parses back as a valid DNS message.
	msg := &dns.Msg{Data: m.Data}
	if err := msg.Unpack(); err != nil {
		t.Errorf("unpack servfail wire: %v", err)
	}
	if !msg.Response || msg.Rcode != dns.RcodeServerFailure {
		t.Errorf("unpacked response flag/rcode = %v/%d, want true/2", msg.Response, msg.Rcode)
	}
}

// TestTruncateWireStaged_KeepsOPTWhenOnlyItOverflows pins RFC 6891 §6.1.1
// end to end: when neither OPT-preserving staged view fits — the authority
// section is smaller than the OPT itself, so both OPT rungs overflow while
// the answer/authority rungs fit — the OPT-less cuts must not fire.  The
// TC fallback keeps the OPT (§6.2.5): an EDNS client whose cookie echo,
// EDE and ECS scope all ride the OPT always gets it back.
func TestTruncateWireStaged_KeepsOPTWhenOnlyItOverflows(t *testing.T) {
	msg := new(dns.Msg)
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF
	zdnsutil.SetReply(msg, req)
	msg.RecursionAvailable = true
	msg.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	// A small authority section (one A RR) — smaller than the OPT below.
	msg.Ns = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "host.example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.2"),
	}}
	// 64 padding bytes make the OPT RR the section's largest record.
	msg.Pseudo = append(msg.Pseudo, &dns.PADDING{Padding: strings.Repeat("00", 64)})
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	full := msg.Data

	wire := full[dns.MsgPrefixSize:]
	ansStart, _ := zdnsutil.SkipWireName(wire, dns.MsgHeaderSize)
	ansStart += 4
	ansEnd, _ := skipWireRRs(wire, ansStart, 1) // end of answers == start of authority
	nsStart := ansEnd
	addStart, _ := skipWireRRs(wire, ansEnd, 1)
	optStart, optEnd, ok := lastWireOPT(wire, addStart)
	if !ok {
		t.Fatal("test wire carries no OPT — helper contract broken")
	}
	optLen := optEnd - optStart
	if optLen <= addStart-nsStart {
		t.Fatalf("test wire: OPT len %d must exceed the authority len %d to pin the overflow corner", optLen, addStart-nsStart)
	}
	budget := addStart // answer+authority fit; the OPT does not
	if budget+optLen <= budget || nsStart+optLen <= budget {
		t.Fatalf("test budget %d does not pin the corner (optLen=%d, addStart=%d, nsStart=%d)", budget, optLen, addStart, nsStart)
	}

	staged := truncateWireStaged(full, budget)

	if staged[dns.MsgPrefixSize+2]&0x02 == 0 {
		t.Error("TC bit not set — the OPT-overflow corner must fall to the TC path (RFC 6891 §6.1.1)")
	}
	an, ns, ar := stagedCounts(staged)
	if an != 0 || ns != 0 || ar != 1 {
		t.Fatalf("RR counts = %d/%d/%d, want 0/0/1 (header+question+OPT)", an, ns, ar)
	}
	parsed := new(dns.Msg)
	parsed.Data = bytes.Clone(staged)
	if err := parsed.Unpack(); err != nil {
		t.Fatalf("staged wire does not parse: %v", err)
	}
	// The fork folds the OPT into Pseudo on Unpack — its presence shows as
	// a non-zero UDPSize.
	if parsed.UDPSize == 0 {
		t.Fatal("OPT dropped on the over-budget staged path (RFC 6891 §6.1.1)")
	}
}

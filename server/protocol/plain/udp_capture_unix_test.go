//go:build unix

package plain

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// TestUDPCaptureRepliesFromQueryDestination pins RFC 2181 §4.1: on a
// wildcard listener, the query's packet-destination control message is
// captured onto the session, so the reply (fork Msg.WriteTo →
// udpoob.Source) leaves from the SAME local address the client targeted —
// and the client's read observes that source.
func TestUDPCaptureRepliesFromQueryDestination(t *testing.T) {
	var mu sync.Mutex
	var captured []byte
	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		if sess := w.Session(); sess != nil && len(sess.OOB) > 0 {
			mu.Lock()
			captured = append([]byte(nil), sess.OOB...)
			mu.Unlock()
		}
		resp := new(dns.Msg)
		zdnsutil.SetReply(resp, r)
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 60, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("1.2.3.4"),
		})
		_, _ = resp.WriteTo(w)
	})

	ctx, cancel := context.WithCancel(context.Background())
	// Wildcard bind — the case RFC 2181 §4.1 exists for.
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		cancel()
		t.Fatalf("listen: %v", err)
	}
	conn := pc.(*net.UDPConn)
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		cancel()
		_ = conn.Close()
		t.Fatalf("client listen: %v", err)
	}
	l := &udpListener{
		handler: handler,
		ctx:     ctx,
		work:    make(chan udpDatagram, 64),
		conns:   []*net.UDPConn{conn},
	}
	l.start(nopGroup{})
	t.Cleanup(func() {
		cancel()
		l.stop()
		_ = client.Close()
	})
	// Let the read loop arm the pktinfo socket options — a datagram queued
	// before SetControlMessage completes carries no control data.
	time.Sleep(100 * time.Millisecond)

	// Send the query TO the specific loopback address.
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: conn.LocalAddr().(*net.UDPAddr).Port}
	if _, err := client.WriteTo(query(0x4321), target); err != nil {
		t.Fatalf("send: %v", err)
	}
	buf := make([]byte, 1500)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, src, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if srcAddr, ok := src.(*net.UDPAddr); !ok || !srcAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("reply source = %v, want 127.0.0.1 (RFC 2181 §4.1)", src)
	}
	reply := new(dns.Msg)
	reply.Data = append([]byte{0, 0}, buf[:n]...)
	binary.BigEndian.PutUint16(reply.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack reply: %v", err)
	}
	if reply.ID != 0x4321 || len(reply.Answer) != 1 {
		t.Fatalf("unexpected reply: id=%x answers=%d", reply.ID, len(reply.Answer))
	}

	// The session carried the received pktinfo with Dst = the address the
	// client targeted — the data udpoob.Source turns into Src for the
	// reply.  An empty capture means the pktinfo path did not engage.
	// Note: Go binds a wildcard listen as a dual-stack AF_INET6 socket, so
	// even a v4 query delivers IPV6_PKTINFO with the mapped address.
	mu.Lock()
	oob := captured
	mu.Unlock()
	if len(oob) == 0 {
		t.Fatal("session OOB is empty — the destination capture did not engage")
	}
	dst := pktinfoDst(oob)
	if dst == nil {
		t.Fatalf("no pktinfo dst parsed from OOB: %v", oob)
	}
	if !dst.To4().Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("captured pktinfo dst = %v, want 127.0.0.1", dst)
	}
}

// pktinfoDst extracts the packet-destination address from kernel-format
// control data, trying the IPv6 (dual-stack) form first.
func pktinfoDst(oob []byte) net.IP {
	cm6 := new(ipv6.ControlMessage)
	if err := cm6.Parse(oob); err == nil && cm6.Dst != nil {
		return cm6.Dst
	}
	cm4 := new(ipv4.ControlMessage)
	if err := cm4.Parse(oob); err == nil && cm4.Dst != nil {
		return cm4.Dst
	}
	return nil
}

// TestUDPFormErrRepliesFromQueryDestination pins RFC 2181 §4.1 on the
// FORMERR path: a multiple-OPT query (unpack failure → datagram FORMERR twin)
// must be answered FROM the address the client queried.  The client binds
// 127.0.0.2 and connects, so a kernel-selected source (127.0.0.1) is dropped
// by its socket — only a pktinfo-pinned reply arrives.
func TestUDPFormErrRepliesFromQueryDestination(t *testing.T) {
	client, err := net.ListenPacket("udp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 not bindable on this platform: %v", err)
	}
	conn := client.(*net.UDPConn)

	handler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) {
		resp := new(dns.Msg)
		zdnsutil.SetReply(resp, r)
		_, _ = resp.WriteTo(w)
	})
	ctx, cancel := context.WithCancel(context.Background())
	pc, err := net.ListenPacket("udp", "0.0.0.0:0")
	if err != nil {
		cancel()
		t.Fatalf("listen: %v", err)
	}
	srv := pc.(*net.UDPConn)
	l := &udpListener{
		handler: handler,
		ctx:     ctx,
		work:    make(chan udpDatagram, 64),
		conns:   []*net.UDPConn{srv},
	}
	l.start(nopGroup{})
	t.Cleanup(func() {
		cancel()
		l.stop()
		_ = srv.Close()
		_ = conn.Close()
	})
	// Let the read loop arm the pktinfo socket options — a datagram queued
	// before SetControlMessage completes carries no control data.
	time.Sleep(100 * time.Millisecond)

	// Connect to the SECOND loopback address: the query's destination is
	// 127.0.0.2, and the connected socket only accepts replies sourced
	// from it.
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: srv.LocalAddr().(*net.UDPAddr).Port}
	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set write deadline: %v", err)
	}

	// Header + question + two OPT records (the fork rejects >1 OPT at
	// unpack; the header itself stays parseable → the FORMERR twin fires).
	body := []byte{}
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0x2222
	if err := req.Pack(); err != nil {
		t.Fatal(err)
	}
	body = append(body, req.Data[dns.MsgPrefixSize:dns.MsgPrefixSize+dns.MsgHeaderSize+17]...) // header + question
	opt := []byte{0x00, 0x29, 0x04, 0xD2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}                  // root, OPT, payload, no options
	body = append(body, opt...)
	body = append(body, opt...)

	if _, err := conn.WriteTo(body, target); err != nil {
		t.Fatalf("send: %v", err)
	}
	buf := make([]byte, 512)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, src, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("no FORMERR reply within 2s — the reply was not sourced from the queried destination 127.0.0.2 (RFC 2181 §4.1): %v", err)
	}
	if srcAddr, ok := src.(*net.UDPAddr); !ok || !srcAddr.IP.Equal(net.IPv4(127, 0, 0, 2)) {
		t.Fatalf("FORMERR reply source = %v, want 127.0.0.2 (RFC 2181 §4.1)", src)
	}
	if n < dns.MsgHeaderSize {
		t.Fatalf("reply too short: %d", n)
	}
	if got := binary.BigEndian.Uint16(buf); got != 0x2222 {
		t.Fatalf("FORMERR ID = %x, want echoed 0x2222", got)
	}
	if rcode := buf[3] & 0x0F; rcode != dns.RcodeFormatError {
		t.Fatalf("rcode = %d, want FORMERR", rcode)
	}
}

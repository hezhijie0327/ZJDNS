//go:build unix

package shared

import (
	"net"
	"testing"
	"time"
)

// TestSourceReplyOOBPinsSource pins the RFC 2181 §4.1 helper end to end:
// a datagram received on a wildcard socket targeting 127.0.0.2 is answered
// from 127.0.0.2 when the reply goes through SourceReplyOOB + WriteToSrc.
// The client binds 127.0.0.2 and connects, so a kernel-selected source
// (127.0.0.1) is dropped by its socket — only a pinned reply arrives.
func TestSourceReplyOOBPinsSource(t *testing.T) {
	client, err := net.ListenPacket("udp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 not bindable on this platform: %v", err)
	}
	conn := client.(*net.UDPConn)

	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(0, 0, 0, 0)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	capture, err := NewUDPCapture(srv)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: srv.LocalAddr().(*net.UDPAddr).Port}
	if _, err := conn.WriteTo([]byte{0x01}, target); err != nil {
		t.Fatalf("send: %v", err)
	}

	buf := make([]byte, 64)
	if err := srv.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	n, src, oob, oobBuf, err := capture.ReadFrom(buf[:32])
	if err != nil {
		t.Fatalf("capture read: %v", err)
	}
	if n != 1 {
		t.Fatalf("read %d bytes, want 1", n)
	}
	replyOOB := SourceReplyOOB(oob)
	ReleaseOOB(oobBuf)
	if len(replyOOB) == 0 {
		t.Fatal("SourceReplyOOB produced no control message — the destination capture did not engage")
	}

	// The reply must leave from 127.0.0.2 (the query's destination).
	if _, err := WriteToSrc(srv, []byte{0x02}, src, replyOOB); err != nil {
		t.Fatalf("WriteToSrc: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 8)
	got, rsrc, err := conn.ReadFrom(reply)
	if err != nil {
		t.Fatalf("client received no reply — the reply was not sourced from the queried destination 127.0.0.2 (RFC 2181 §4.1): %v", err)
	}
	if got != 1 || reply[0] != 0x02 {
		t.Fatalf("reply payload = %v, want [2]", reply[:got])
	}
	if srcAddr, ok := rsrc.(*net.UDPAddr); !ok || !srcAddr.IP.Equal(net.IPv4(127, 0, 0, 2)) {
		t.Fatalf("reply source = %v, want 127.0.0.2", rsrc)
	}
}

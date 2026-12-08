package dnscrypt

import (
	"net"
	"runtime"
	"testing"
	"time"
)

// TestRelaySocketsReleaseDrainsQueue pins the pool's core invariant: a
// released socket carries NO readable datagram into the next borrow — a
// late response from a previous exchange is indistinguishable on the wire
// from a fresh one, so a stale packet here becomes a wasted client round
// trip.
func TestRelaySocketsReleaseDrainsQueue(t *testing.T) {
	p := newRelaySockets(4)
	sock := p.acquire()
	if sock == nil {
		t.Fatal("acquire failed")
	}

	// Stuff the queue through the loopback: three datagrams land after the
	// socket has been checked out.
	dst := sock.LocalAddr()
	sender, err := net.DialUDP("udp", nil, dst.(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	for i := range 3 {
		if _, err := sender.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	// Let the datagrams reach the kernel queue before draining.
	deadline := time.Now().Add(time.Second)
	one := make([]byte, 1)
	if err := sock.SetReadDeadline(deadline); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	for i := range 3 {
		if _, _, err := sock.ReadFromUDP(one); err != nil {
			t.Fatalf("read queued datagram %d: %v", i, err)
		}
	}
	// The queue now provably held datagrams; re-stuff it for the drain and
	// wait for loopback delivery to land in the kernel queue — the writes
	// are async, and releasing before arrival would vacuously pass.
	for i := range 3 {
		if _, err := sender.Write([]byte{byte(i)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	time.Sleep(200 * time.Millisecond)

	p.release(sock)

	// Platform contract: unix proves the socket dry and parks it for reuse;
	// non-unix (syscall.Recvfrom unavailable) cannot prove it dry and falls
	// back to create-per-exchange — release closes, the next acquire is a
	// fresh socket.  Both satisfy the invariant the test exists for: no
	// datagram from the stuffed queue can leak into a later borrow.
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		reused := p.acquire()
		if reused == sock {
			t.Fatal("non-unix release must not park an undrained socket")
		}
		select {
		case c := <-p.free:
			_ = c.Close()
			t.Fatal("pool parked a socket it could not prove dry")
		default:
		}
		_ = reused.Close()
		return
	}

	reused := p.acquire()
	if reused != sock {
		t.Fatal("release must park the drained socket for reuse")
	}
	if err := reused.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, _, err := reused.ReadFromUDP(one); err == nil {
		t.Fatal("reused socket still holds a pending datagram — the drain leaked it")
	}

	// A release past the pool cap closes instead of parking.
	for range cap(p.free) + 1 {
		p.release(reused)
	}
	select {
	case c := <-p.free:
		_ = c.Close()
		t.Fatal("pool holds more sockets than its cap")
	default:
	}
}

//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package ipttl

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestReadFrom_NoAllocsBeyondRecvmsg verifies the unix recvmsg path adds no
// per-packet heap allocation of its own: ReadFrom must allocate no more than
// a direct unix.Recvmsg on the same socket.  The floor is the library's —
// the Sockaddr it returns, plus whatever its address buffer costs on the
// platform (1 per read on darwin, 2 on linux/amd64) — so it is measured
// here, never assumed.  The x/net path it replaced allocated a control
// message, a Sockaddr and a UDPAddr per read — ~1B allocations on a loaded
// server.
func TestReadFrom_NoAllocsBeyondRecvmsg(t *testing.T) {
	client, server := localUDPPair(t, "udp4", net.IPv4(127, 0, 0, 1))

	c := New(server)
	if c == nil {
		t.Skip("platform does not support IP_RECVTTL — skipping capture test")
	}
	rc, err := server.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var fd uintptr
	if err := rc.Control(func(f uintptr) { fd = f }); err != nil {
		t.Fatalf("Control: %v", err)
	}

	payload := []byte("alloc-check")
	buf := make([]byte, 1500)
	oob := newControlBuf()
	direct := func() {
		if _, err := client.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, _, _, _, err := unix.Recvmsg(int(fd), buf, oob, unix.MSG_DONTWAIT); err != nil {
			t.Fatalf("Recvmsg: %v", err)
		}
	}
	wrapped := func() {
		if _, err := client.Write(payload); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, _, err := c.ReadFrom(buf); err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
	}

	// Warmup: first read may allocate lazily (oob buffer, closures).
	direct()
	wrapped()

	floor := testing.AllocsPerRun(100, direct)
	got := testing.AllocsPerRun(100, wrapped)
	if got > floor {
		t.Fatalf("ReadFrom allocates %.2f objects/read, more than the unix.Recvmsg floor of %.2f", got, floor)
	}
}

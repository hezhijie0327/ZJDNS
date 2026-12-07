//go:build unix

// Relay socket-queue drain (unix): Go network fds are O_NONBLOCK under the
// runtime poller, so one RawConn.Read pass consumes the pending datagrams
// without ever waiting — Recvfrom reports EWOULDBLOCK once the queue is dry.

package dnscrypt

import (
	"net"
	"syscall"
)

// relayDrainMaxPackets bounds one drain pass — a target flooding the queue
// while it is being consumed cannot hold the releasing worker forever.
const relayDrainMaxPackets = 128

// relayDrainBufSize bounds one dropped datagram; oversized datagrams are
// read as a truncated prefix, which still consumes exactly one datagram.
const relayDrainBufSize = 1500

// drainRelaySocket consumes every datagram pending on c and reports whether
// the queue is provably dry (true = the socket is safe to reuse).
func drainRelaySocket(c *net.UDPConn) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	consumed := 0
	dry := false
	// f returns true only when the queue is dry or the packet cap is hit;
	// a false return would make RawConn.Read wait for readability — never
	// wanted here, so every exit path returns true.
	_ = rc.Read(func(fd uintptr) bool {
		drop := make([]byte, relayDrainBufSize)
		for {
			if consumed >= relayDrainMaxPackets {
				dry = consumed < relayDrainMaxPackets // a capped drain is not provably dry
				return true
			}
			_, _, errno := syscall.Recvfrom(int(fd), drop, 0)
			if errno != nil {
				dry = true // EWOULDBLOCK — queue dry
				return true
			}
			consumed++
		}
	})
	return dry
}

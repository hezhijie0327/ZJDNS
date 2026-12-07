//go:build !unix

// Relay socket-queue drain (non-unix): syscall.Recvfrom is unavailable, so
// a returned socket cannot be proven dry — the pool falls back to
// create-per-exchange (release closes instead of parking).

package dnscrypt

import (
	"net"
)

// drainRelaySocket never proves the queue dry on this platform.
func drainRelaySocket(*net.UDPConn) bool {
	return false
}

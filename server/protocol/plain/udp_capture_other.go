//go:build !unix

package plain

import (
	"net"

	shared "zjdns/server/protocol/shared"
)

// udpCapture is the shared pktinfo capture's no-op twin (server/protocol/
// shared): pktinfo is not plumbed on this platform, so reads degrade to
// plain ReadFromUDP and replies keep the kernel-selected source (documented
// RFC 2181 §4.1 degradation).
type udpCapture = shared.UDPCapture

func newUDPCapture(conn *net.UDPConn) (*udpCapture, error) { return shared.NewUDPCapture(conn) }

func releaseOOB(buf *[]byte) { shared.ReleaseOOB(buf) }

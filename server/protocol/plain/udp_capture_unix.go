//go:build unix

package plain

import (
	"net"

	shared "zjdns/server/protocol/shared"
)

// udpCapture is the shared pktinfo capture (server/protocol/shared): the
// RFC 2181 §4.1 read-and-reply-from-destination discipline runs identically
// on every UDP listener, so the implementation lives in one place.
type udpCapture = shared.UDPCapture

func newUDPCapture(conn *net.UDPConn) (*udpCapture, error) { return shared.NewUDPCapture(conn) }

// releaseOOB returns a pooled control-message buffer taken by a read.
func releaseOOB(buf *[]byte) { shared.ReleaseOOB(buf) }

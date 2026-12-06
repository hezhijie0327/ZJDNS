//go:build !unix

package plain

import (
	"net"
)

// udpCapture is a no-op off unix: the pktinfo control messages that carry
// the packet destination are not plumbed on this platform, so reads degrade
// to plain ReadFromUDP and replies keep the kernel-selected source (the
// pre-RFC 2181 §4.1 behavior).
type udpCapture struct {
	conn *net.UDPConn
}

func newUDPCapture(conn *net.UDPConn) (*udpCapture, error) {
	return &udpCapture{conn: conn}, nil
}

func (c *udpCapture) readFrom(buf []byte) (n int, src *net.UDPAddr, oob []byte, err error) {
	n, src, err = c.conn.ReadFromUDP(buf)
	return n, src, nil, err
}

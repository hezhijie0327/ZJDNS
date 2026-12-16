//go:build !unix

// UDP pktinfo capture — not plumbed on this platform: reads degrade to plain
// ReadFromUDP and replies keep the kernel-selected source (the pre-RFC 2181
// §4.1 behavior), documented degradation.

package shared

import (
	"net"
)

// UDPCapture is the no-op capture twin: pktinfo control messages that carry
// the packet destination are not available on this platform.
type UDPCapture struct {
	conn *net.UDPConn
}

// NewUDPCapture always succeeds here — every read degrades to plain
// ReadFromUDP.
func NewUDPCapture(conn *net.UDPConn) (*UDPCapture, error) {
	return &UDPCapture{conn: conn}, nil
}

func (c *UDPCapture) ReadFrom(buf []byte) (n int, src *net.UDPAddr, oob []byte, oobBuf *[]byte, err error) {
	n, src, err = c.conn.ReadFromUDP(buf)
	return n, src, nil, nil, err
}

// ReleaseOOB is a no-op here — no pooled control-message buffer exists.
func ReleaseOOB(*[]byte) {}

// SourceReplyOOB returns nil here — no captured destination exists.
func SourceReplyOOB([]byte) []byte { return nil }

// WriteToSrc degrades to a plain WriteTo — the kernel selects the source.
func WriteToSrc(conn *net.UDPConn, p []byte, addr net.Addr, _ []byte) (int, error) {
	return conn.WriteTo(p, addr)
}

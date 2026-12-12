//go:build unix

package plain

import (
	"net"
	"net/netip"
	"runtime"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// udpCapture reads datagrams together with the packet-destination control
// message (RFC 2181 §4.1: a reply's source address must equal the
// destination address of the query — on multi-addressed hosts a
// kernel-selected source can differ and the client drops the reply as
// unsolicited).  The captured OOB travels on the fork's dns.Session;
// Msg.WriteTo feeds it through udpoob.Source, which marshals Src=dst for
// the reply write.
type udpCapture struct {
	conn *net.UDPConn
	pc   *ipv4.PacketConn // nil where the kernel already sources replies correctly
	msgs []ipv4.Message   // single-element backing array — ReadBatch fills it in place
}

// oobBufPool recycles the per-datagram control-message copy.  The kernel
// delivers pktinfo on every read for wildcard (and, on Linux, all) binds;
// a fresh make per packet is one heap allocation on the hottest path.
var oobBufPool = sync.Pool{New: func() any {
	b := make([]byte, udpOOBSize)
	return &b
}}

var udpOOBSize = max(
	len(ipv4.NewControlMessage(ipv4.FlagDst|ipv4.FlagInterface)),
	len(ipv6.NewControlMessage(ipv6.FlagDst|ipv6.FlagInterface)),
)

// udpOOBSize is the control-message buffer for one received datagram: the
// kernel delivers either family's pktinfo (IP_RECVDSTADDR / IPV6_PKTINFO),
// so the buffer covers the larger of the two.
// newUDPCapture enables the Dst/Interface control messages on conn.  A
// non-nil error means pktinfo is unavailable for this socket/platform and
// the caller must degrade to plain reads (kernel-selected reply source).
func newUDPCapture(conn *net.UDPConn) (*udpCapture, error) {
	c := &udpCapture{
		conn: conn,
		msgs: []ipv4.Message{{Buffers: make([][]byte, 1), OOB: make([]byte, udpOOBSize)}},
	}
	if runtime.GOOS == "darwin" {
		// Per udp(4) on darwin, enabling IP_RECVDSTADDR pins a
		// specific-address socket's local address to INADDR_ANY — only the
		// dual-stack v6 wildcard and the wildcard v4 socket need the
		// control messages; a specific bind already replies from its own
		// address.  Mirrors the fork's udp_darwin.go.
		ip := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
		switch {
		case ip.Is6():
			err6 := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
			err4 := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
			if err6 != nil && err4 != nil {
				return nil, err4
			}
		case ip.Is4() && ip == netip.IPv4Unspecified():
			if err := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err != nil {
				return nil, err
			}
		default:
			// Specific-address bind — the kernel already sources replies
			// from the bound address; no control messages needed.
			return c, nil
		}
	} else {
		err6 := ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
		err4 := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
		if err6 != nil && err4 != nil {
			return nil, err4
		}
	}
	c.pc = ipv4.NewPacketConn(conn)
	return c, nil
}

// readFrom reads one datagram into buf and returns it with the source
// address and the received OOB control data (kernel wire format — exactly
// what the fork's udpoob.Source parses).  oob is nil when no control data
// was delivered.
func (c *udpCapture) readFrom(buf []byte) (n int, src *net.UDPAddr, oob []byte, oobBuf *[]byte, err error) {
	if c.pc == nil {
		n, src, err = c.conn.ReadFromUDP(buf)
		return n, src, nil, nil, err
	}
	msg := &c.msgs[0]
	msg.Buffers[0] = buf
	msg.Addr = nil
	msg.N, msg.NN, msg.Flags = 0, 0, 0
	if _, err = c.pc.ReadBatch(c.msgs, 0); err != nil {
		return 0, nil, nil, nil, err
	}
	if msg.NN > 0 {
		oobBuf = oobBufPool.Get().(*[]byte)
		oob = (*oobBuf)[:msg.NN]
		copy(oob, msg.OOB[:msg.NN])
	}
	return msg.N, msg.Addr.(*net.UDPAddr), oob, oobBuf, nil
}

// releaseOOB returns a pooled control-message buffer taken by readFrom.
func releaseOOB(buf *[]byte) {
	if buf != nil {
		oobBufPool.Put(buf)
	}
}

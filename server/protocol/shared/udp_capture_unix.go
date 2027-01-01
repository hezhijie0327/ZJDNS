//go:build unix

// UDP pktinfo capture: read a datagram together with its packet-destination
// control message and write the reply sourced from that destination
// (RFC 2181 §4.1 — on multi-addressed or anycast hosts a kernel-selected
// source can differ from the queried address and clients drop the reply as
// unsolicited).  Adopted by the listeners reading through this package
// (plain UDP, DNSCrypt UDP, the shared dispatch); the dedicated DTLS and
// DTLCP listeners bind their own sockets (pion/gotlcp) and keep the
// kernel-selected source on multi-addressed hosts.

package shared

import (
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// UDPCapture reads datagrams together with the packet-destination control
// message.  The captured OOB travels to the reply write through
// SourceReplyOOB / WriteToSrc, which pin the reply's source address to the
// query's destination.
type UDPCapture struct {
	conn *net.UDPConn
	pc   *ipv4.PacketConn // nil where the kernel already sources replies correctly
	msgs []ipv4.Message   // single-element backing array — ReadBatch fills it in place
}

// udpOOBBufPool recycles the per-datagram control-message copy.  The kernel
// delivers pktinfo on every read for wildcard (and, on Linux, all) binds;
// a fresh make per packet is one heap allocation on the hottest path.
var udpOOBBufPool = sync.Pool{New: func() any {
	b := make([]byte, udpOOBSize)
	return &b
}}

// udpOOBSize is the control-message buffer for one received datagram: the
// kernel delivers either family's pktinfo (IP_RECVDSTADDR / IPV6_PKTINFO),
// so the buffer covers the larger of the two.
var udpOOBSize = max(
	len(ipv4.NewControlMessage(ipv4.FlagDst|ipv4.FlagInterface)),
	len(ipv6.NewControlMessage(ipv6.FlagDst|ipv6.FlagInterface)),
)

// NewUDPCapture enables the Dst/Interface control messages on conn.  A
// non-nil error means pktinfo is unavailable for this socket/platform and
// the caller must degrade to plain reads (kernel-selected reply source).
func NewUDPCapture(conn *net.UDPConn) (*UDPCapture, error) {
	c := &UDPCapture{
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

// ReadFrom reads one datagram into buf and returns it with the source
// address and the received OOB control data (kernel wire format).  oobBuf
// is a pooled buffer the caller must return with ReleaseOOB; oob is nil
// when no control data was delivered.
func (c *UDPCapture) ReadFrom(buf []byte) (n int, src *net.UDPAddr, oob []byte, oobBuf *[]byte, err error) {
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
		oobBuf = udpOOBBufPool.Get().(*[]byte)
		oob = (*oobBuf)[:msg.NN]
		copy(oob, msg.OOB[:msg.NN])
	}
	return msg.N, msg.Addr.(*net.UDPAddr), oob, oobBuf, nil
}

// ReleaseOOB returns a pooled control-message buffer taken by a read.
func ReleaseOOB(buf *[]byte) {
	if buf != nil {
		udpOOBBufPool.Put(buf)
	}
}

// SourceReplyOOB takes received pktinfo control data (kernel wire format)
// and returns the send-side control message that pins a reply's source
// address to the query's destination (RFC 2181 §4.1).  Mirrors the fork's
// internal udpoob.Source; nil when no destination was captured.
func SourceReplyOOB(oob []byte) []byte {
	cm6 := new(ipv6.ControlMessage)
	if err := cm6.Parse(oob); err == nil && cm6.Dst != nil {
		// If the dst is definitely an IPv6, use ipv6's ControlMessage to
		// respond; otherwise use ipv4's because ipv6's marshal ignores
		// IPv4 addresses.
		if cm6.Dst.To4() == nil {
			*cm6 = ipv6.ControlMessage{Src: cm6.Dst}
			return cm6.Marshal()
		}
		return (&ipv4.ControlMessage{Src: cm6.Dst}).Marshal()
	}
	cm4 := new(ipv4.ControlMessage)
	if err := cm4.Parse(oob); err == nil && cm4.Dst != nil {
		*cm4 = ipv4.ControlMessage{Src: cm4.Dst}
		return cm4.Marshal()
	}
	return nil
}

// WriteToSrc writes p to addr on conn with the pre-marshalled send-side
// control message from SourceReplyOOB (nil → kernel-selected source).
func WriteToSrc(conn *net.UDPConn, p []byte, addr net.Addr, sendOOB []byte) (int, error) {
	if len(sendOOB) == 0 {
		return conn.WriteTo(p, addr)
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, fmt.Errorf("pktinfo reply source needs a *net.UDPAddr target, got %T", addr)
	}
	ap := udpAddr.AddrPort()
	n, _, err := conn.WriteMsgUDPAddrPort(p, sendOOB, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	return n, err
}

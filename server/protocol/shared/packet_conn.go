// Per-client virtual packet connections over the shared UDP port: the
// demux packet conn (deadline-aware queue reader), and the DTLS/QUIC
// client-side conns the dispatcher hands to each protocol stack.

package shared

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/internal/pool"
)

// DemuxPacket is one datagram routed to a per-client queue.
type DemuxPacket struct {
	Data []byte
	Addr net.Addr
	// ReplyOOB is the pre-marshalled send-side control message sourcing a
	// reply from this datagram's packet destination (RFC 2181 §4.1); nil
	// where pktinfo is unavailable.  Immutable after dispatch — the
	// receiving conn stashes it for its reply writes.
	ReplyOOB []byte
}

// DemuxPacketConn routes one client's datagrams from the shared listener
// socket.  ReadFrom drains the per-client queue (filled by the dispatch
// loop); WriteTo sends back through the shared socket so the client
// always sees the listener's source port, pinned to the queried
// destination (RFC 2181 §4.1).
type DemuxPacketConn struct {
	Shared   *net.UDPConn
	Remote   net.Addr
	Ch       chan DemuxPacket
	lastSeen atomic.Int64 // unix seconds of the last dispatched datagram
	closed   atomic.Bool
	// replyOOB stashes the latest datagram's send-side pktinfo
	// (latest-wins: one client flow arrives over one source path).  The
	// box is freshly allocated by the dispatch loop per captured datagram.
	replyOOB atomic.Pointer[[]byte]
	// sendMu serialises the dispatch-loop channel send against Close's
	// close(Ch): the protocol handler (idle timeout, error path) closes the
	// conn from ITS goroutine while the dispatch loop is sending — an
	// unguarded send on the closed channel panicked the whole dispatch
	// loop and killed the shared port.
	sendMu  sync.Mutex
	dlMu    sync.Mutex
	dlCh    chan struct{}
	dlTimer *time.Timer
}

// addrKey is an allocation-free map key for UDP client addresses.
// Fixed-size arrays are comparable, unlike net.UDPAddr's IP slice.
type addrKey struct {
	ip   [16]byte
	port uint16
	// zone is the IPv6 zone index — link-local peers on different
	// interfaces (fe80::1%eth0 vs fe80::1%eth1) are distinct demux
	// identities; one key for both would cross-deliver datagrams.
	zone string
}

type packetBuf struct {
	data     []byte
	src      *net.UDPAddr
	n        int
	replyOOB []byte // send-side pktinfo — the RFC 2181 §4.1 reply source
}

type dtlsClientConn struct {
	ch       chan packetBuf
	shared   *net.UDPConn
	remote   net.Addr
	lastSeen atomic.Int64 // unix seconds of the last dispatched datagram
	closed   atomic.Bool
	// replyOOB stashes the latest datagram's send-side pktinfo — the
	// RFC 2181 §4.1 reply source — same latest-wins discipline as
	// DemuxPacketConn.
	replyOOB atomic.Pointer[[]byte]
	// release frees the per-client admission slot reserved for this conn
	// (Close runs it once — the CAS guard makes repeat closes idempotent).
	release func()
	// sendMu guards the dispatch send against the pion-side Close (idle
	// timeout closes the conn from the DTLS accept goroutine).
	sendMu sync.Mutex
}

type quicPacketConn struct {
	ch     chan packetBuf
	shared *net.UDPConn
	closed atomic.Bool
	done   chan struct{}
	// sendMu gives dispatch and Close the guarded-send discipline of
	// DemuxPacketConn: without it, a datagram racing Close's drain is
	// stranded in the open channel — one pooled 8 KiB buffer leaked until
	// GC per race.
	sendMu sync.Mutex
}

// Client-state bounds for the shared UDP dispatch loop.  Every unique
// (source IP, port) gets a classification-map entry and, for
// connection-oriented UDP protocols, a per-client conn + goroutine —
// without a bound, NAT port churn or a spoofed-source flood grows them
// without limit.
const (
	// peerProtoMax caps the classification map; on overflow it is rebuilt
	// from scratch (classifications are re-derived from the next datagram).
	peerProtoMax = 1 << 16

	// quicDispatchQueue bounds the per-connection packet queue inside the
	// QUIC packet conn wrapper (backpressure depth, C-L6).
	quicDispatchQueue = 256

	// demuxWorkersPerClient bounds concurrent per-client DNSCrypt handler
	// goroutines on the shared port.  Measured steady state for one
	// multiplexing client is ~16 in flight at 24k pps; 64 gives 4x headroom
	// before the inline-saturation fallback engages.
	demuxWorkersPerClient = 64

	// demuxDispatchQueue bounds the per-client DNSCrypt/DTLCP packet queue.
	// It replaces the kernel socket buffer a dedicated listener would give:
	// too-small queues drop legitimate bursts from one multiplexing client.
	demuxDispatchQueue = 256

	// clientIdleTimeout bounds how long a silent per-client conn is kept.
	clientIdleTimeout = 60 * time.Second

	// reapCheckEveryPackets gates the reap clock reads and map scans to a
	// fixed amortised cost per datagram.
	reapCheckEveryPackets = 1024
)

// DemuxDispatchQueueDepth is the per-client dispatch queue depth for
// standalone (non-shared-port) demux listeners — same sizing as the shared
// path: too-small queues drop legitimate bursts from one client.
const DemuxDispatchQueueDepth = demuxDispatchQueue

// PacketBufPool manages pooled datagram buffers.  The dispatch loop
// allocates from the pool; consumers copy data out and return the buffer.
var PacketBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pool.SecureBufferSize)
		return &b
	},
}

// ---------------------------------------------------------------------------
// DemuxPacketConn methods
// ---------------------------------------------------------------------------

func (d *DemuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		d.dlMu.Lock()
		dl := d.dlCh
		d.dlMu.Unlock()
		if dl == nil {
			pkt, ok := <-d.Ch
			if !ok {
				return 0, nil, net.ErrClosed
			}
			return d.copyPacket(p, pkt)
		}
		select {
		case pkt, ok := <-d.Ch:
			if !ok {
				return 0, nil, net.ErrClosed
			}
			return d.copyPacket(p, pkt)
		case <-dl:
			d.dlMu.Lock()
			still := d.dlCh == dl
			d.dlMu.Unlock()
			if still {
				return 0, nil, os.ErrDeadlineExceeded
			}
		}
	}
}

// copyPacket copies a queued datagram into p, surfacing
// io.ErrShortBuffer when p is too small instead of silently truncating.
// The pooled datagram buffer is always returned to PacketBufPool.
func (d *DemuxPacketConn) copyPacket(p []byte, pkt DemuxPacket) (int, net.Addr, error) {
	// Stash the reply-source pktinfo before the caller can reply.
	if len(pkt.ReplyOOB) > 0 {
		oob := pkt.ReplyOOB
		d.replyOOB.Store(&oob)
	}
	// Restore the full pool buffer before returning it to the pool.
	// pkt.Data is a sub-slice ([:n]) of the pool buffer; the pool expects
	// the original SecureBufferSize-length slice (New returns make([]byte, N)).
	full := pkt.Data[:cap(pkt.Data)]
	if len(p) < len(pkt.Data) {
		PacketBufPool.Put(&full)
		return 0, pkt.Addr, io.ErrShortBuffer
	}
	n := copy(p, pkt.Data)
	PacketBufPool.Put(&full)
	return n, pkt.Addr, nil
}

func (d *DemuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	// RFC 2181 §4.1: source the reply from the destination the client
	// queried — the dispatch loop captures the pktinfo of this conn's
	// datagrams and ReadFrom stashed it above.
	if oobPtr := d.replyOOB.Load(); oobPtr != nil {
		return WriteToSrc(d.Shared, p, addr, *oobPtr)
	}
	return d.Shared.WriteTo(p, addr)
}

func (d *DemuxPacketConn) Close() error {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	if d.closed.CompareAndSwap(false, true) {
		close(d.Ch)
		// Drain queued datagrams back to the packet pool — they would
		// otherwise be GC'd.  The sendMu critical section guarantees no
		// concurrent Send races the drain (Send returns false once closed
		// is set).
		for pkt := range d.Ch {
			full := pkt.Data[:cap(pkt.Data)]
			PacketBufPool.Put(&full)
		}
	}
	return nil
}

// Send enqueues one datagram.  It reports false when the conn is closed or
// the queue is full — the caller must return the pool buffer.  ALL senders
// must go through this guarded path (sendMu + closed CAS): a bare send on
// the exported Ch races a concurrent Close with a panic that kills the
// whole dispatch loop.
func (d *DemuxPacketConn) Send(pkt DemuxPacket) bool {
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	if d.closed.Load() {
		return false
	}
	select {
	case d.Ch <- pkt:
		return true
	default:
		return false
	}
}

func (d *DemuxPacketConn) LocalAddr() net.Addr { return d.Shared.LocalAddr() }

func (d *DemuxPacketConn) RemoteAddr() net.Addr { return d.Remote }

func (d *DemuxPacketConn) SetDeadline(t time.Time) error { return d.SetReadDeadline(t) }

func (d *DemuxPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (d *DemuxPacketConn) setReadDeadlineLocked(t time.Time) {
	if d.dlTimer != nil {
		d.dlTimer.Stop()
		d.dlTimer = nil
	}
	d.dlCh = nil
	if t.IsZero() {
		return
	}
	ch := make(chan struct{})
	d.dlCh = ch
	d.dlTimer = time.AfterFunc(time.Until(t), func() { close(ch) })
}

func (d *DemuxPacketConn) SetReadDeadline(t time.Time) error {
	d.dlMu.Lock()
	defer d.dlMu.Unlock()
	d.setReadDeadlineLocked(t)
	return nil
}

// ---------------------------------------------------------------------------
// DTLS client conn
// ---------------------------------------------------------------------------

func makeAddrKey(a *net.UDPAddr) addrKey {
	var k addrKey
	k.port = uint16(a.Port) //nolint:gosec // G115: UDP port always fits uint16
	if len(a.IP) == 4 {
		copy(k.ip[12:], a.IP)
	} else {
		copy(k.ip[:], a.IP)
	}
	k.zone = a.Zone
	return k
}

func (c *dtlsClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	pkt, ok := <-c.ch
	if !ok {
		return 0, nil, net.ErrClosed
	}
	// Stash the reply-source pktinfo before the caller can reply.
	if len(pkt.replyOOB) > 0 {
		oob := pkt.replyOOB
		c.replyOOB.Store(&oob)
	}
	if len(p) < pkt.n {
		PacketBufPool.Put(&pkt.data)
		// io.ErrShortBuffer (net.Conn contract), NOT net.ErrClosed — a
		// merely-small caller buffer must not tear the connection down.
		return 0, pkt.src, io.ErrShortBuffer
	}
	n := copy(p, pkt.data[:pkt.n])
	PacketBufPool.Put(&pkt.data)
	return n, pkt.src, nil
}

func (c *dtlsClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	// RFC 2181 §4.1: source the reply from the destination the client
	// queried (stashed by ReadFrom); without a capture, kernel-selected.
	if oobPtr := c.replyOOB.Load(); oobPtr != nil {
		return WriteToSrc(c.shared, p, c.remote, *oobPtr)
	}
	return c.shared.WriteTo(p, c.remote)
}

func (c *dtlsClientConn) Close() error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.CompareAndSwap(false, true) {
		close(c.ch)
		if c.release != nil {
			c.release() // free the per-client admission slot (A6-6)
		}
	}
	// Drain queued datagram buffers back to the packet pool — they would
	// otherwise be GC'd.
	for {
		select {
		case pkt, ok := <-c.ch:
			if !ok {
				return nil
			}
			PacketBufPool.Put(&pkt.data)
		default:
			return nil
		}
	}
}

func (c *dtlsClientConn) LocalAddr() net.Addr { return c.shared.LocalAddr() }

func (c *dtlsClientConn) RemoteAddr() net.Addr { return c.remote }

func (c *dtlsClientConn) SetDeadline(_ time.Time) error { return nil }

func (c *dtlsClientConn) SetReadDeadline(_ time.Time) error { return nil }

func (c *dtlsClientConn) SetWriteDeadline(_ time.Time) error { return nil }

// ---------------------------------------------------------------------------
// DTLS packet listener
// ---------------------------------------------------------------------------

func newQUICPacketConn(udpConn *net.UDPConn) *quicPacketConn {
	return &quicPacketConn{
		ch:     make(chan packetBuf, quicDispatchQueue),
		shared: udpConn,
		done:   make(chan struct{}),
	}
}

func (c *quicPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt, ok := <-c.ch:
		if !ok {
			return 0, nil, net.ErrClosed
		}
		if len(p) < pkt.n {
			PacketBufPool.Put(&pkt.data)
			// Silent truncation hides data loss — report it.
			return 0, pkt.src, io.ErrShortBuffer
		}
		n := copy(p, pkt.data[:pkt.n])
		PacketBufPool.Put(&pkt.data)
		return n, pkt.src, nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

// WriteTo stays a bare write deliberately: QUIC routes replies by
// connection ID, not IP source fidelity — RFC 2181 §4.1 governs DNS
// datagram replies, and quic-go owns the reply addressing.
func (c *quicPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return c.shared.WriteTo(p, addr)
}

func (c *quicPacketConn) Close() error {
	// The channel is never closed (ReadFrom watches done), so the drain is
	// a non-blocking select — and because dispatch is the only sender and
	// holds sendMu, no datagram can enqueue behind the drain.
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.CompareAndSwap(false, true) {
		close(c.done)
	}
	for {
		select {
		case pkt, ok := <-c.ch:
			if !ok {
				return nil
			}
			PacketBufPool.Put(&pkt.data)
		default:
			return nil
		}
	}
}

func (c *quicPacketConn) LocalAddr() net.Addr { return c.shared.LocalAddr() }

func (c *quicPacketConn) SetDeadline(_ time.Time) error { return nil }

func (c *quicPacketConn) SetReadDeadline(_ time.Time) error { return nil }

func (c *quicPacketConn) SetWriteDeadline(_ time.Time) error { return nil }

func (c *quicPacketConn) SetReadBuffer(bytes int) error { return c.shared.SetReadBuffer(bytes) }

func (c *quicPacketConn) SetWriteBuffer(bytes int) error { return c.shared.SetWriteBuffer(bytes) }

func (c *quicPacketConn) dispatch(src *net.UDPAddr, pb *[]byte, n int) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if c.closed.Load() {
		PacketBufPool.Put(pb)
		return
	}
	select {
	case c.ch <- packetBuf{data: *pb, src: src, n: n}:
	default:
		PacketBufPool.Put(pb)
		noteDispatchDrop("quic")
	}
}

// ---------------------------------------------------------------------------
// startUDPGroup — start one UDP shared port group
// ---------------------------------------------------------------------------

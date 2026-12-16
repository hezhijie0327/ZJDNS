package shared

import (
	"net"
	"sync"
	"sync/atomic"
	"zjdns/internal/log"
)

type dtlsAcceptResult struct {
	conn net.PacketConn
	addr net.Addr
}

type dtlsPacketListener struct {
	udpConn  *net.UDPConn
	acceptCh chan dtlsAcceptResult
	mu       sync.Mutex
	clients  map[addrKey]*dtlsClientConn
	closed   atomic.Bool
	done     chan struct{}
	// admit/release reserve the shared per-client slot while this conn
	// exists (including its pending-handshake state): a spoofed-source
	// ClientHello flood must not grow the map without bound — the same
	// admission discipline as the DNSCrypt/DTLCP paths.
	admit   func() bool
	release func()
}

type sharedDTLSClient struct {
	mu    sync.Mutex
	conns map[addrKey]*DemuxPacketConn
}

type sharedDNSCryptClient struct {
	mu    sync.Mutex
	conns map[addrKey]*DemuxPacketConn
}

// ---------------------------------------------------------------------------
// Vars
// ---------------------------------------------------------------------------

func newDTLSPacketListener(udpConn *net.UDPConn, admit func() bool, release func()) *dtlsPacketListener {
	return &dtlsPacketListener{
		udpConn:  udpConn,
		acceptCh: make(chan dtlsAcceptResult, 64),
		clients:  make(map[addrKey]*dtlsClientConn),
		done:     make(chan struct{}),
		admit:    admit,
		release:  release,
	}
}

func (l *dtlsPacketListener) Accept() (net.PacketConn, net.Addr, error) {
	select {
	case r, ok := <-l.acceptCh:
		if !ok {
			return nil, nil, net.ErrClosed
		}
		return r.conn, r.addr, nil
	case <-l.done:
		return nil, nil, net.ErrClosed
	}
}

func (l *dtlsPacketListener) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		close(l.done)
		l.mu.Lock()
		for _, c := range l.clients {
			_ = c.Close()
		}
		l.mu.Unlock()
	}
	return nil
}

func (l *dtlsPacketListener) Addr() net.Addr { return l.udpConn.LocalAddr() }

// dispatch routes a DTLS datagram to the per-client channel, creating a
// new client connection (and Accept entry) on first sight — gated on the
// per-client admission slot, released when the conn closes.
// Ownership of the pooled buffer pb transfers to the client channel (no
// second copy); pb is returned to the pool only on drop/closed paths.
func (l *dtlsPacketListener) dispatch(src *net.UDPAddr, pb *[]byte, n int, replyOOB []byte) {
	key := makeAddrKey(src)

	l.mu.Lock()
	cc, ok := l.clients[key]
	if !ok {
		if !l.admit() {
			// Per-client cap reached — a spoofed-source ClientHello flood
			// must not mint pending handshake state; drop like a full
			// queue (the client retransmits).
			l.mu.Unlock()
			PacketBufPool.Put(pb)
			return
		}
		cc = &dtlsClientConn{
			ch:      make(chan packetBuf, 32),
			shared:  l.udpConn,
			remote:  src,
			release: l.release,
		}
		l.clients[key] = cc
		l.mu.Unlock()

		select {
		case l.acceptCh <- dtlsAcceptResult{conn: cc, addr: src}:
		default:
			// Accept queue full — nobody will serve this conn.  Drop it now
			// or the client's handshake stalls for the full idle-reap window
			// with the conn still registered.
			l.mu.Lock()
			delete(l.clients, key)
			l.mu.Unlock()
			_ = cc.Close()
			PacketBufPool.Put(pb)
			return
		}
	} else {
		l.mu.Unlock()
	}

	cc.lastSeen.Store(log.NowUnix())
	cc.sendMu.Lock()
	if cc.closed.Load() {
		cc.sendMu.Unlock()
		PacketBufPool.Put(pb)
		return
	}
	select {
	case cc.ch <- packetBuf{data: *pb, src: src, n: n, replyOOB: replyOOB}:
	default:
		PacketBufPool.Put(pb)
	}
	cc.sendMu.Unlock()
}

// ---------------------------------------------------------------------------
// QUIC packet conn
// ---------------------------------------------------------------------------

package plain

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	shared "zjdns/server/protocol/shared"

	"codeberg.org/miekg/dns"
)

// udpDatagram is one received datagram handed from a shard read loop to a
// worker.  buf is a shared.PacketBufPool buffer — ownership moves with the
// struct; the worker returns it after serving.  oob carries the received
// pktinfo control data (kernel wire format); the reply sources from it
// (RFC 2181 §4.1).
type udpDatagram struct {
	conn   *net.UDPConn
	buf    *[]byte
	n      int
	src    *net.UDPAddr
	oob    []byte
	oobBuf *[]byte // pooled control-message buffer — returned by its worker
}

// udpListener serves plain DNS over UDP on sharded REUSEPORT sockets feeding
// a fixed worker pool — replacing the fork dns.Server loop (single-socket
// read + goroutine per datagram), whose measured ceiling was ~108k QPS with
// ~40% of CPU in per-packet goroutine scheduling.  The kernel hashes each
// client 4-tuple to one shard, so per-client affinity holds.
type udpListener struct {
	handler dns.Handler
	ctx     context.Context

	conns     []*net.UDPConn
	readWG    sync.WaitGroup
	workerWG  sync.WaitGroup
	work      chan udpDatagram
	drops     atomic.Uint64
	closeOnce sync.Once
}

// udpResponseWriter adapts a shard socket + per-query session to the fork's
// dns.ResponseWriter so the server bridge (pack, EDNS size clamp, TC
// truncation, response write) runs unchanged on the hand-rolled path.
// Worker-local: conn and sess fields are swapped per datagram.
type udpResponseWriter struct {
	conn *net.UDPConn
	sess *dns.Session
}

// startUDP launches the hand-rolled sharded UDP listener serving udpHandler
// (the server bridge).  The listener's design rationale lives in udpListener.
func (s *Server) startUDP(g Group, ctx context.Context, handler dns.Handler) error {
	if s.config.ListenerPort(config.ProtoUDP) == "" {
		return nil
	}

	addrs, err := zdnsutil.ResolveBindAddrs(config.ProtoUDP, s.config.ListenerPort(config.ProtoUDP))
	if err != nil {
		return fmt.Errorf("UDP address resolution: %w", err)
	}
	shards := 1
	if shared.ReusePortSupported() {
		shards = config.DefaultUDPDispatchShards
	}

	l := &udpListener{
		handler: handler,
		ctx:     ctx,
		work:    make(chan udpDatagram, config.DefaultServerGoroutineLimit),
	}
	for _, addr := range addrs {
		for range shards {
			var lc net.ListenConfig
			if control := shared.UDPListenControl(shards > 1); control != nil {
				lc = net.ListenConfig{Control: control}
			}
			pc, err := lc.ListenPacket(ctx, "udp", addr)
			if err != nil {
				l.stop()
				return fmt.Errorf("UDP listen on %s: %w", addr, err)
			}
			l.conns = append(l.conns, pc.(*net.UDPConn))
		}
	}
	s.udp = l
	l.start(g)
	log.Infof("PLAIN: UDP server started on %v", addrs)
	return nil
}

// start launches the read loops (one per shard socket) and the shared worker
// pool.  Must be called once; stop must be called on ctx cancellation.
func (l *udpListener) start(g Group) {
	for range config.DefaultServerGoroutineLimit {
		l.workerWG.Go(func() {
			l.workerLoop()
		})
	}
	for _, conn := range l.conns {
		l.readWG.Add(1)
		go func(conn *net.UDPConn) {
			defer l.readWG.Done()
			l.readLoop(conn)
		}(conn)
	}
	g.Go(func() error {
		defer zdnsutil.HandlePanic("UDP server")
		<-l.ctx.Done()
		l.stop()
		return nil
	})
}

// stop closes the shard sockets (unblocking the read loops), then closes the
// work channel once every read loop has exited so workers drain in-flight
// datagrams before exiting.
func (l *udpListener) stop() {
	l.closeOnce.Do(func() {
		for _, conn := range l.conns {
			_ = conn.Close()
		}
		l.readWG.Wait()
		close(l.work)
		l.workerWG.Wait()
		if n := l.drops.Load(); n > 0 {
			log.Warnf("PLAIN: UDP dispatch dropped %d datagrams under worker saturation", n)
		}
		log.Infof("PLAIN: UDP server(s) shut down")
	})
}

// readLoop reads datagrams directly into pooled buffers and hands them to the
// worker pool.  Read bound is pool.SecureBufferSize (8 KiB) — Go's
// ReadFromUDP silently truncates larger datagrams and the parse then fails to
// a silent drop, matching (and exceeding) the fork's 1232-byte read bound.
func (l *udpListener) readLoop(conn *net.UDPConn) {
	capture, err := newUDPCapture(conn)
	if err != nil {
		log.Infof("PLAIN: UDP destination capture unavailable on %s: %v — replies use the kernel-selected source (RFC 2181 §4.1 degraded)", conn.LocalAddr(), err)
	}
	for {
		select {
		case <-l.ctx.Done():
			return
		default:
		}
		pb := shared.PacketBufPool.Get().(*[]byte)
		// Read at MsgPrefixSize so the delivered buffer is fork-style
		// Msg.Data: process fills the length prefix before Unpack.
		n, src, oob, oobBuf, err := capture.ReadFrom((*pb)[dns.MsgPrefixSize:])
		if err != nil {
			shared.PacketBufPool.Put(pb)
			select {
			case <-l.ctx.Done():
				return
			default:
			}
			if zdnsutil.IsTemporaryError(err) {
				// Transient: a Debug line and a short pause, so an error
				// that never clears cannot spin the shard.
				zdnsutil.ReadRetry(l.ctx, "PLAIN", "UDP read", err)
				continue
			}
			zdnsutil.ReadStop("PLAIN", "UDP read", err)
			return
		}
		select {
		case l.work <- udpDatagram{conn: conn, buf: pb, n: n, src: src, oob: oob, oobBuf: oobBuf}:
		default:
			// Worker pool saturated — drop; a DNS client retransmits.
			shared.PacketBufPool.Put(pb)
			releaseOOB(oobBuf)
			l.drops.Add(1)
		}
	}
}

// workerLoop serves datagrams until the work channel closes.
func (l *udpListener) workerLoop() {
	w := &udpResponseWriter{}
	sess := &dns.Session{}
	for d := range l.work {
		l.process(d, w, sess)
	}
}

// process serves one datagram, recovering panics so a bad query cannot kill
// a pool worker; the buffer returns to the pool on every path.
func (l *udpListener) process(d udpDatagram, w *udpResponseWriter, sess *dns.Session) {
	defer zdnsutil.HandlePanic("UDP query worker")
	defer shared.PacketBufPool.Put(d.buf)
	defer releaseOOB(d.oobBuf)
	w.conn, w.sess = d.conn, sess
	// The received OOB travels on the session: the fork's Msg.WriteTo feeds
	// it through udpoob.Source and replies from Src=dst (RFC 2181 §4.1) —
	// nil OOB keeps the kernel-selected source.
	sess.Addr, sess.OOB = d.src, d.oob
	// Assemble the fork-style Msg.Data: length prefix + datagram.
	data := (*d.buf)[:dns.MsgPrefixSize+d.n]
	binary.BigEndian.PutUint16(*d.buf, uint16(d.n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
	l.serveDatagram(w, data)
}

// serveDatagram runs the accept/reject semantics of the fork's serveDNS on a
// fully parsed message and hands accepted queries to the server bridge.
func (l *udpListener) serveDatagram(w *udpResponseWriter, data []byte) {
	req := pool.DefaultMessage.Get()
	req.Data = data
	if err := req.Unpack(); err != nil {
		// Unparseable — but only wire-level garbage may stay silent: a
		// header-parseable body that failed on a semantic rule (the fork's
		// "multiple OPT RRs" is the common one) must get a FORMERR
		// (RFC 6891 §6.1.2, RFC 8906 §5 — the stream path already answers
		// via formErrFrame; this is its datagram twin).
		if frame := shared.FormErrFrame(data); frame != nil {
			// Route through the fork's Msg.WriteTo: it applies
			// udpoob.Source(sess.OOB), so the FORMERR leaves from the
			// queried address (RFC 2181 §4.1) — the bare w.Write dropped
			// the captured destination exactly on this error path.
			formErr := pool.DefaultMessage.Get()
			formErr.Data = frame
			if _, wErr := formErr.WriteTo(w); wErr != nil && log.IsDebug() {
				log.Debugf("PLAIN: UDP FORMERR write to %s failed: %v", w.RemoteAddr(), wErr)
			}
			pool.DefaultMessage.Put(formErr)
		}
		if log.IsDebug() {
			log.Debugf("PLAIN: UDP unpack from %s failed: %v", w.RemoteAddr(), err)
		}
		pool.DefaultMessage.Put(req)
		return
	}
	switch action := dns.DefaultMsgAcceptFunc(req); action {
	case dns.MsgAccept:
	case dns.MsgIgnore:
		pool.DefaultMessage.Put(req)
		return
	case dns.MsgReject, dns.MsgRejectNotImplemented, dns.MsgRejectRefused:
		switch action {
		case dns.MsgRejectNotImplemented:
			req.Rcode = dns.RcodeNotImplemented
		case dns.MsgRejectRefused:
			req.Rcode = dns.RcodeRefused
		default:
			req.Rcode = dns.RcodeFormatError
		}
		req.Response = true
		req.Authoritative = false
		req.Zero = false
		req.Reset() // clears the RR sections; header (ID/opcode/QR) survives
		if err := req.Pack(); err != nil {
			pool.DefaultMessage.Put(req)
			return
		}
		_, _ = req.WriteTo(w)
		pool.DefaultMessage.Put(req)
		return
	}
	l.handler.ServeDNS(l.ctx, w, req)
	// The bridge is synchronous and retains nothing past ServeDNS, so both
	// the message and its wire (a PacketBufPool buffer) recycle here.
	pool.DefaultMessage.Put(req)
}

func (w *udpResponseWriter) LocalAddr() net.Addr   { return w.conn.LocalAddr() }
func (w *udpResponseWriter) RemoteAddr() net.Addr  { return w.sess.Addr }
func (w *udpResponseWriter) Conn() net.Conn        { return w.conn }
func (w *udpResponseWriter) Session() *dns.Session { return w.sess }
func (w *udpResponseWriter) Close() error          { return nil }
func (w *udpResponseWriter) Hijack()               {}

// Write routes through WriteMsgUDP with the session address; OOB is nil —
// the kernel selects the reply source.  DNS replies never land here: the
// FORMERR twin (serveDatagram) writes via the fork's Msg.WriteTo, which
// takes the session path for *net.UDPConn writers and applies
// udpoob.Source(sess.OOB).  Write remains an interface obligation for
// non-reply frames.
func (w *udpResponseWriter) Write(b []byte) (int, error) {
	n, _, err := w.conn.WriteMsgUDP(b, nil, w.sess.Addr)
	return n, err
}

// The RFC 7766 stream-connection server: the read/serve/write loop shared by
// plain TCP, DoT and TLCP.

package shared

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// StreamConfig carries what the stream transports differ in.
type StreamConfig struct {
	// Prefix is the canonical log component ("PLAIN", "TLS", "TLCP").
	Prefix string
	// Meta is the request metadata every query of the connection carries;
	// ServeStream fills in ClientIP and ClientName.
	Meta *edns.RequestMeta
	// IdleTimeout bounds the wait for a frame (RFC 7766 §6.2.3), measured
	// from the previous frame's arrival.
	IdleTimeout time.Duration
	// HandshakeTimeout bounds the first read, which triggers the lazy
	// TLS/TLCP handshake: a flood of idle connections that never complete it
	// must not hold their slot for the whole idle timeout.  Zero gives the
	// first read IdleTimeout instead (plain TCP).
	HandshakeTimeout time.Duration
	// ClientName resolves the client-name credential ("{name}.{domain}"
	// SNI) once the handshake is complete, after the first frame's length
	// bytes arrive — ConnectionState() before that returns a zero state.
	// Nil = none.
	ClientName func(conn net.Conn) string
}

// writeTask is one queued response frame; pooled reports whether data
// aliases a pool.DefaultBuffer allocation.
type writeTask struct {
	data   []byte
	pooled bool
}

// streamTask is one frame handed from the reader to a fixed query worker —
// the pooled frame buffer rides along; ownership transfers with the task.
// (The test file's streamQuery helper builds wire frames — different thing.)
type streamTask struct {
	query     *dns.Msg
	meta      *edns.RequestMeta
	pooledBuf []byte
}

const (
	// streamReadBufferSize is the connection reader's buffer size.
	streamReadBufferSize = 4096
	// maxWriteBatch caps the frames coalesced into one write.
	maxWriteBatch = 16
)

// ServeStream reads RFC 1035 length-prefixed DNS frames from conn and serves
// each query on a bounded worker goroutine — full RFC 7766 pipelining:
// responses leave through a dedicated writer goroutine in completion order,
// coalesced into batched writes.  It returns on a client half-close, a read
// error or parent's cancellation, once the accepted queries' workers are
// done.  The caller owns conn.
func ServeStream(conn net.Conn, parent context.Context, handler edns.DNSHandler, cfg *StreamConfig) {
	prefix := cfg.Prefix
	reader := bufio.NewReaderSize(conn, streamReadBufferSize)
	remote := conn.RemoteAddr()
	meta := cfg.Meta
	meta.ClientIP = zdnsutil.ClientIPFromAddr(remote)
	writerLabel, workerLabel := prefix+" stream writer", prefix+" stream query worker"

	connCtx, connCancel := context.WithCancel(parent)

	writeCh := make(chan writeTask, config.DefaultDOTWriteChannelSize)

	writerDone := make(chan struct{})
	go func() {
		defer zdnsutil.HandlePanic(writerLabel)
		defer close(writerDone)
		writeFrames(conn, writeCh, prefix, remote, connCancel)
	}()

	// Fixed per-connection query workers off a buffered channel: the
	// buffered send keeps the reader parked (TCP backpressure) exactly like
	// the old workerCap acquire, minus a goroutine create/destroy per frame
	// (~1-3 us each — the same cost plain UDP shed with its fixed pool).
	// Frames still complete out of order (RFC 7766 §6.2.1.1), as before.
	tasks := make(chan streamTask, config.DefaultMaxPipe)
	var wg sync.WaitGroup
	for range config.DefaultMaxPipe {
		wg.Go(func() {
			for t := range tasks {
				// The panic guard wraps the task, not the loop: a recovered
				// panic returns the enclosing FUNCTION, so a guard on this
				// frame would retire one worker per handler panic (sixteen
				// of those park the reader past its idle-timeout safety
				// net).  One panic kills one query.
				func() {
					defer zdnsutil.HandlePanic(workerLabel)
					serveStreamQuery(handler, t, writeCh, connCtx, prefix)
				}()
			}
		})
	}

	// readClean marks a client half-close (io.EOF after complete frames):
	// responses to already-received queries must still flush, so the
	// workers' writeCh sends are not raced against connCancel.  A non-clean
	// exit (error, reset) cancels first — the connection cannot carry the
	// responses anyway.
	readClean := false
	defer func() {
		if !readClean {
			connCancel() // broken connection — abort in-flight workers first
		}
		close(tasks) // park the reader-side select; workers drain and exit
		wg.Wait()    // wait for workers to finish
		connCancel() // workers done — release any residual Done selects

		// Drain any remaining write tasks — the writer goroutine may have
		// exited early on a write error, leaving pooled buffers in the
		// channel.  Return those buffers to the pool.
		draining := true
		for draining {
			select {
			case task, ok := <-writeCh:
				if !ok {
					draining = false
				} else if task.pooled {
					pool.DefaultBuffer.Put(task.data)
				}
			default:
				draining = false
			}
		}
		close(writeCh) // now close writer channel
		<-writerDone   // wait for writer to drain
	}()

	var lengthBuf [zdnsutil.DNSFramePrefixLen]byte
	firstRead := true
	for {
		if connCtx.Err() != nil {
			return
		}

		// The first ReadFull triggers the TLS handshake (lazy handshake in
		// crypto/tls).  Use the HANDSHAKE timeout for the first read only;
		// the idle deadline is re-armed once each complete message arrives.
		if firstRead {
			timeout := cfg.HandshakeTimeout
			if timeout <= 0 {
				timeout = cfg.IdleTimeout
			}
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
		}

		if _, err := io.ReadFull(reader, lengthBuf[:]); err != nil {
			if errors.Is(err, io.EOF) {
				readClean = true
			} else if !errors.Is(err, net.ErrClosed) && !zdnsutil.IsTemporaryError(err) {
				if log.IsDebug() {
					log.Debugf("%s: stream read from %s failed: %v", prefix, remote, err)
				}
			}
			return
		}

		// The first read succeeded — the TLS handshake is complete.  Resolve
		// the per-connection client name once: ConnectionState() takes the
		// handshake mutex and copies the whole state, so per-frame
		// recomputation is pure hot-path cost.
		if firstRead {
			firstRead = false
			if cfg.ClientName != nil {
				meta.ClientName = cfg.ClientName(conn)
			}
		}
		msgLength := binary.BigEndian.Uint16(lengthBuf[:])
		// The frame length is a uint16 and dns.MaxMsgSize == MaxUint16, so
		// no upper-bound check is expressible — zero is the only impossible
		// value on the wire.
		if msgLength == 0 {
			return
		}

		var pooledBuf []byte // non-nil when using a pool buffer, for later Put
		var msgBuf []byte
		// The frame (length prefix + body) is read into one buffer so the
		// delivered req.Data is fork-style: prefix + message, what Unpack wants.
		frameLen := zdnsutil.DNSFramePrefixLen + int(msgLength)
		if frameLen <= pool.SecureBufferSize {
			pooledBuf = pool.DefaultBuffer.Get()
			msgBuf = pooledBuf[:frameLen]
		} else {
			msgBuf = make([]byte, frameLen)
		}
		copy(msgBuf, lengthBuf[:])
		// RFC 7766 §6.2.3: the deadline armed before the length prefix
		// covers the COMPLETE message — re-arming here (before the body)
		// would give prefix and body one idle timeout each and double the
		// slow-read window.  The next frame's idle deadline is armed below,
		// once the message has been read in full.
		if _, err := io.ReadFull(reader, msgBuf[zdnsutil.DNSFramePrefixLen:]); err != nil {
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))

		req := pool.DefaultMessage.Get()
		req.Data = msgBuf
		if err := req.Unpack(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s: stream unpack from %s failed: %v", prefix, remote, err)
			}
			// RFC 8906 §4: a silently dropped frame leaves a stream client's
			// retransmit looping on the same connection until its timeout —
			// answer FORMERR (question echoed when it parses) and keep the
			// connection in frame sync (the stream equivalent of the UDP
			// path's MsgAcceptFunc rejection).  Built BEFORE the buffers go
			// back to the pool — Put zeroes them.
			frame := FormErrFrame(msgBuf)
			pool.DefaultMessage.Put(req)
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			if frame != nil {
				select {
				case writeCh <- writeTask{data: frame}:
				case <-connCtx.Done():
				}
				continue
			}
			return // frame too short to echo even the header — abandon the connection
		}
		// pooledBuf must NOT be returned to the pool here: req.Data points
		// into it and the query worker re-reads it during processing.
		// Ownership transfers to the worker.
		select {
		case tasks <- streamTask{query: req, meta: meta, pooledBuf: pooledBuf}:
		case <-connCtx.Done():
			pool.DefaultMessage.Put(req)
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			return
		}
	}
}

// writeFrames drains writeCh and flushes queued frames to conn in batched
// net.Buffers rounds — up to maxWriteBatch frames per flush with ONE write
// deadline per batch.  The loaded-server profile is syscall-bound, and
// pipelined bursts otherwise pay a deadline-set plus a Write per frame (one
// TLS/TLCP record each).  A flush error aborts the writer after returning
// every pooled buffer of the batch; the caller's drain path recovers
// whatever was still queued behind the failure.
func writeFrames(conn net.Conn, writeCh <-chan writeTask, prefix string, remote net.Addr, connCancel context.CancelFunc) {
	frames := make(net.Buffers, 0, maxWriteBatch)
	tasks := make([]writeTask, 0, maxWriteBatch)
	flush := func() error {
		_ = conn.SetWriteDeadline(time.Now().Add(config.DefaultDNSQueryTimeout))
		_, err := frames.WriteTo(conn)
		for _, t := range tasks {
			if t.pooled {
				pool.DefaultBuffer.Put(t.data)
			}
		}
		frames = frames[:0]
		tasks = tasks[:0]
		return err
	}
	for task := range writeCh {
		frames = append(frames, task.data)
		tasks = append(tasks, task)
	drain:
		for len(frames) < maxWriteBatch {
			select {
			case t, ok := <-writeCh:
				if !ok {
					break drain
				}
				frames = append(frames, t.data)
				tasks = append(tasks, t)
			default:
				break drain
			}
		}
		if err := flush(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s: stream write to %s failed: %v", prefix, remote, err)
			}
			connCancel()
			return
		}
	}
}

// FormErrFrame builds a framed FORMERR response for an unparseable stream
// frame (RFC 8906 §4: a silent drop leaves a connected client's retransmits
// looping on the same connection until its timeout).  The ID, opcode and RD
// bit are echoed from the received header; the question is echoed when it
// parses off the wire, otherwise the response carries header only
// (QDCOUNT=0).  data is the received fork-style frame (2-byte prefix +
// body); nil when even the response header cannot be built.
func FormErrFrame(data []byte) []byte {
	body := data[zdnsutil.DNSFramePrefixLen:]
	if len(body) < dns.MsgHeaderSize {
		return nil
	}
	var question []byte
	if qdcount := binary.BigEndian.Uint16(body[4:6]); qdcount >= 1 {
		if off, ok := zdnsutil.SkipWireName(body, dns.MsgHeaderSize); ok && off+4 <= len(body) {
			question = body[dns.MsgHeaderSize : off+4]
		}
	}
	qlen := len(question)
	frame := make([]byte, zdnsutil.DNSFramePrefixLen+dns.MsgHeaderSize+qlen)
	//nolint:gosec // G115: header+question is bounded by the received frame (≤ MaxMsgSize), fits uint16
	binary.BigEndian.PutUint16(frame, uint16(dns.MsgHeaderSize+qlen))
	h := frame[zdnsutil.DNSFramePrefixLen:]
	binary.BigEndian.PutUint16(h, binary.BigEndian.Uint16(body)) // ID echo
	h[2] = 0x80 | body[2]&0x78 | body[2]&0x01                    // QR=1, opcode + RD echoed
	h[3] = dns.RcodeFormatError
	if qlen > 0 {
		binary.BigEndian.PutUint16(h[4:6], 1) // QDCOUNT = the echoed question
		copy(h[dns.MsgHeaderSize:], question)
	}
	return frame
}

// serveStreamQuery resolves one streamed query and hands the framed response
// to the connection's writer — the per-frame body the fixed worker pool runs.
func serveStreamQuery(handler edns.DNSHandler, t streamTask, writeCh chan<- writeTask, connCtx context.Context, prefix string) {
	defer pool.DefaultMessage.Put(t.query)
	if t.pooledBuf != nil {
		defer pool.DefaultBuffer.Put(t.pooledBuf)
	}

	response := handler.ServeDNS(t.query, t.meta)
	if response == t.query { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response == nil {
		return
	}
	defer pool.DefaultMessage.Put(response)

	// Build the framed wire: pack straight into the frame's spare
	// capacity, or copy a pre-packed cache-hit wire verbatim (Pack
	// would re-serialize its nil RR sections into a header-only
	// frame).  A pooled frame is released exactly once — after the
	// writer's writev (Message.Put's ReleaseWire skips cleared Data).
	frameBuf := pool.DefaultBuffer.Get()
	writeBuf, pooled, ok := zdnsutil.PackStreamFrame(frameBuf, response)
	if !ok {
		if log.IsDebug() {
			log.Debugf("%s: stream response pack/size failed", prefix)
		}
		pool.DefaultBuffer.Put(frameBuf)
		return
	}
	if !pooled {
		pool.DefaultBuffer.Put(frameBuf) // response outgrew the frame — heap frame in use
	}

	select {
	case writeCh <- writeTask{data: writeBuf, pooled: pooled}:
	case <-connCtx.Done():
		// Abnormal in every normal flow (idle closes happen after
		// writes flush): the connection's context died with a
		// response in hand — e.g. a server errgroup cancellation (a
		// startup error elsewhere tears down this ctx).
		if log.IsDebug() {
			if len(t.query.Question) > 0 {
				log.Debugf("%s: stream response for %s discarded — connection context cancelled", prefix, t.query.Question[0].Header().Name)
			} else {
				log.Debugf("%s: stream response discarded — connection context cancelled", prefix)
			}
		}
		if pooled {
			pool.DefaultBuffer.Put(writeBuf)
		}
		// else: the frame was already returned, and writeBuf is a
		// separately allocated slice that will be GC'd.
	}
}

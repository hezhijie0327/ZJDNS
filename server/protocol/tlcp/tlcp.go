package tlcp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"gitee.com/Trisia/gotlcp/tlcp"
)

// tcpKeepAliveListener wraps a net.Listener to enable TCP keep-alive.
type tcpKeepAliveListener struct {
	net.Listener
}

// dotWriteTask is one queued response frame; pooled reports whether data
// aliases a pool.DefaultBuffer allocation.
type dotWriteTask struct {
	data   []byte
	pooled bool
}

// dotConnBufferSize is the reader buffer size (mirrors the TLS DoT reader).
const dotConnBufferSize = 4096

func (k *tcpKeepAliveListener) Accept() (net.Conn, error) {
	conn, err := k.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
	}
	return conn, nil
}

func (s *Server) startDOTServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.dotPort)
	if err != nil {
		return fmt.Errorf("resolve bind addrs: %w", err)
	}

	for _, addr := range addrs {
		rawListener, err := net.Listen("tcp", addr)
		if err != nil {
			// Fail fast, matching tls/tls.go and the server's own policy —
			// a configured endpoint that cannot bind is a configuration
			// error and must fail startup.
			return fmt.Errorf("TLCP DoT listen on %s: %w", addr, err)
		}

		tlcpCfg := s.tlcpConfig.Clone()
		tlcpCfg.NextProtos = config.NextProtoDOT
		tlcpListener := tlcp.NewListener(&tcpKeepAliveListener{Listener: rawListener}, tlcpCfg)

		s.listenerMu.Lock()
		s.dotListeners = append(s.dotListeners, tlcpListener)
		s.listenerMu.Unlock()

		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP DoT server")
			s.serveDOT(tlcpListener)
			return nil
		})
	}
	log.Infof("TLCP: DoT server started on %v (TLCP)", addrs)
	return nil
}

// ServeDOT accepts TLCP DoT connections from a listener (exported for shared-port Manager).
func (s *Server) ServeDOT(listener net.Listener) {
	s.serveDOT(listener)
}

func (s *Server) serveDOT(listener net.Listener) {
	defer zdnsutil.HandlePanic("TLCP DoT server")
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Debugf("TLCP: DoT accept error: %v", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		// Track the conn so Shutdown can close it and unblock the blocking
		// read loop.
		s.listenerMu.Lock()
		s.dotConns[conn] = struct{}{}
		s.listenerMu.Unlock()

		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP DoT handler")
			defer func() {
				s.listenerMu.Lock()
				delete(s.dotConns, conn)
				s.listenerMu.Unlock()
			}()
			s.handleDOTConn(conn)
			return nil
		})
	}
}

func (s *Server) handleDOTConn(conn net.Conn) {
	defer zdnsutil.HandlePanic("TLCP DoT handler")
	defer func() { _ = conn.Close() }()

	clientIP := zdnsutil.ClientIPFromAddr(conn.RemoteAddr())
	// Client-name credential: "{name}.{domain}" SNI ("" when absent).
	// gotlcp's listener hands over the conn with a lazy handshake —
	// ConnectionState() before the first read returns a zero state, so the
	// name resolves after the first frame read below.
	clientName := ""

	// Short pre-handshake deadline for the first read: a flood of idle TLCP
	// connections must not hold a shared serverGroup slot for the full 60s
	// idle timeout (mirrors the TLS package, tls.go:81).
	_ = conn.SetReadDeadline(time.Now().Add(config.DefaultTLSHandshakeTimeout))

	reader := bufio.NewReaderSize(conn, dotConnBufferSize)
	connCtx, connCancel := context.WithCancel(s.ctx)
	defer connCancel()

	writeCh := make(chan dotWriteTask, config.DefaultDOTWriteChannelSize)

	writerDone := make(chan struct{})
	go func() {
		defer zdnsutil.HandlePanic("TLCP DoT writer")
		defer close(writerDone)
		dotWriterLoop(conn, writeCh, clientIP, connCancel)
	}()

	var wg sync.WaitGroup
	// readClean marks a client half-close (io.EOF after complete frames):
	// responses to already-received queries must still flush, so the
	// workers' writeCh sends are not raced against connCancel. A non-clean
	// exit (error, reset) cancels first — the connection cannot carry the
	// responses anyway.
	readClean := false
	defer func() {
		if !readClean {
			connCancel() // broken connection — abort in-flight workers first
		}
		wg.Wait()
		connCancel() // workers done — release any residual Done selects

		// Drain any remaining write tasks — the writer goroutine may have
		// exited early on a write error, leaving pooled buffers in the
		// channel. Return those buffers to the pool.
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
		close(writeCh)
		<-writerDone
	}()

	workerCap := make(chan struct{}, config.DefaultMaxPipe)

	var lengthBuf [zdnsutil.DNSFramePrefixLen]byte
	firstRead := true
	for {
		if connCtx.Err() != nil {
			return
		}

		if firstRead {
			_ = conn.SetReadDeadline(time.Now().Add(config.DefaultTLSHandshakeTimeout))
		}
		if _, err := io.ReadFull(reader, lengthBuf[:]); err != nil {
			if errors.Is(err, io.EOF) {
				readClean = true
			} else if !errors.Is(err, net.ErrClosed) {
				log.Debugf("TLCP: DoT read error from %s: %v", clientIP, err)
			}
			return
		}
		// First read succeeded — extend to the regular idle deadline and
		// resolve the SNI credential once: the lazy TLCP handshake has
		// completed, so ConnectionState() now reports the client's
		// ServerName (zero state before this point).  ConnectionState()
		// takes the handshake mutex and copies the whole state, so
		// per-frame recomputation is pure hot-path cost.
		if firstRead {
			firstRead = false
			if tc, ok := conn.(*tlcp.Conn); ok {
				clientName = zdnsutil.ClientNameFromSNI(tc.ConnectionState().ServerName, s.domain)
			}
		}
		_ = conn.SetReadDeadline(time.Now().Add(config.DefaultTCPPoolIdleTimeout))

		msgLength := binary.BigEndian.Uint16(lengthBuf[:])
		if msgLength == 0 || msgLength > dns.MaxMsgSize {
			return
		}

		// Pooled read path (mirrors tls.go): the pooled buffer outlives
		// ServeDNS because the pre-packed pipeline re-reads req.Data
		// inside processing.
		var pooledBuf []byte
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
		if _, err := io.ReadFull(reader, msgBuf[zdnsutil.DNSFramePrefixLen:]); err != nil {
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			return
		}

		req := pool.DefaultMessage.Get()
		req.Data = msgBuf
		if err := req.Unpack(); err != nil {
			pool.DefaultMessage.Put(req)
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			continue
		}
		isPooled := pooledBuf != nil

		select {
		case workerCap <- struct{}{}:
		case <-connCtx.Done():
			pool.DefaultMessage.Put(req)
			if pooledBuf != nil {
				pool.DefaultBuffer.Put(pooledBuf)
			}
			return
		}

		wg.Add(1)
		go func(query *dns.Msg, pooledBuf []byte, isPooled bool) {
			defer func() { <-workerCap }()
			defer zdnsutil.HandlePanic("TLCP DoT query worker")
			defer wg.Done()
			defer pool.DefaultMessage.Put(query)
			defer func() {
				if isPooled {
					pool.DefaultBuffer.Put(pooledBuf)
				}
			}()

			resp := s.handler.ServeDNS(query, edns.RequestMeta{ClientIP: clientIP, ClientName: clientName, IsSecure: true, Protocol: config.ProtoTLCP})
			if resp == query { //nolint:revive // identity guard: ServeDNS must never return the request
				resp = nil
			}
			if resp == nil {
				return
			}

			frame, frameOK, ok := buildDOTFrame(resp)
			defer pool.DefaultMessage.Put(resp)
			if !ok {
				return // pack error or oversize — drop this response, keep the connection
			}
			select {
			case writeCh <- dotWriteTask{data: frame, pooled: frameOK}:
			case <-connCtx.Done():
				if frameOK {
					pool.DefaultBuffer.Put(frame)
				}
			}
		}(req, pooledBuf, isPooled)
	}
}

// buildDOTFrame packs resp (skipping Pack for pre-packed cache-hit wires) and
// wraps it in a 2-byte length-prefixed frame from the buffer pool. Returns
// (frame, frameFromPool, ok).
func buildDOTFrame(resp *dns.Msg) (frame []byte, fromPool, ok bool) {
	// PackStreamFrame serializes synthetic responses straight into the pooled
	// frame's spare capacity (resp.Data is cleared afterwards so Message.Put
	// never re-releases the frame buffer) and copies pre-packed cache-hit
	// wires verbatim — the same helper as the plain and TLS DoT paths.
	poolBuf := pool.DefaultBuffer.Get()
	frame, fromPool, ok = zdnsutil.PackStreamFrame(poolBuf, resp)
	if !fromPool {
		pool.DefaultBuffer.Put(poolBuf) // heap frame in use, or pack/size failure
	}
	if !ok {
		log.Debugf("TLCP: DoT response pack/size error")
	}
	return frame, fromPool, ok
}

// dotWriterLoop drains writeCh and flushes queued frames to the gotlcp
// connection in batched net.Buffers rounds — up to maxWriteBatch frames per
// flush with ONE write deadline per batch (ported from the plain/TLS DoT
// writers, plain/tcp.go and tls/tls.go: the loaded-server profile is
// syscall-bound, and pipelined bursts otherwise pay a deadline-set plus a
// Write per frame, each producing its own TLCP record).  A flush error
// aborts the writer after returning every pooled buffer of the batch; the
// caller's drain path (see handleDOTConn) recovers whatever was still
// queued behind the failure.
func dotWriterLoop(conn net.Conn, writeCh <-chan dotWriteTask, clientIP net.IP, connCancel context.CancelFunc) {
	const maxWriteBatch = 16
	frames := make(net.Buffers, 0, maxWriteBatch)
	tasks := make([]dotWriteTask, 0, maxWriteBatch)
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
			log.Debugf("TLCP: DoT write error to %s: %v", clientIP, err)
			connCancel()
			return
		}
	}
}

// Conn: one TCP/DoT connection multiplexing pipelined DNS queries (RFC
// 7766) — the exchange path with optional splitguard segmentation, the
// length-prefixed read loop, and lifecycle.

package pool

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"

	msgpool "zjdns/internal/pool"
)

type pending struct {
	resultCh chan *dns.Msg
	qname    string // RFC 7766 §7: verify response matches query
	qtype    uint16
	qclass   uint16
}

// Conn is a pipelined TCP connection that multiplexes multiple in-flight
// queries.
type Conn struct {
	conn      net.Conn
	addr      string
	writeMu   sync.Mutex
	mu        sync.RWMutex
	inflight  map[uint16]*pending
	nextID    atomic.Uint32
	lastUsed  atomic.Int64 // log.NowUnix() of the last query — LRU eviction key
	capacity  chan struct{}
	inFlight  atomic.Int32
	maxPipe   int32
	closed    atomic.Bool
	closeOnce sync.Once

	segmentSize int // 0 = no segmentation

	// bare switches the framing from RFC 1035 §4.2.2 length-prefixed
	// frames (TCP, DoT) to RFC 8094 §3.3 bare records (DTLS): one DNS
	// message per record, no prefix on the wire.
	bare bool

	// datagram marks a UDP transport (DTLS per RFC 8094, DTLCP per GM/T
	// 0128): the edns-tcp-keepalive option is TCP-transport-scoped and
	// RFC 7828 §3.2.1 forbids it on UDP queries, so datagram conns never
	// attach it — regardless of their framing (DTLS is bare-recorded, DTLCP
	// rides the fork-style length prefix).
	datagram bool

	// keepaliveTimeout is the idle timeout honoured from the upstream's
	// edns-tcp-keepalive advertisement (RFC 7828 §3.2.2), in nanoseconds;
	// 0 = the DefaultTCPPoolIdleTimeout default, keepaliveCloseIdle = the
	// upstream asked for the connection to be closed.
	keepaliveTimeout atomic.Int64
}

// dnsIDMask bounds the per-connection tracking ID to the 16-bit DNS message
// ID space.
const dnsIDMask = 0xFFFF

// keepaliveCloseIdle is the keepaliveTimeout sentinel for an upstream
// edns-tcp-keepalive TIMEOUT of 0 (RFC 7828 §3.2.2/§3.4): the server asks
// for the connection to be closed — no further queries are admitted, and it
// closes once the outstanding exchanges have drained.
const keepaliveCloseIdle int64 = -1

// bareBufPool backs the bare-framing read loop: a (D)TLS record plaintext
// is bounded by the DNS message max, and the read reserves
// dns.MsgPrefixSize so FrameDTLSRecord can wrap a bare record in place.
var bareBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize)
		return &b
	},
}

func newConn(addr string, conn net.Conn, maxPipe int) *Conn {
	return newConnMode(addr, conn, maxPipe, false, false)
}

// newBareConn is newConn's RFC 8094 §3.3 twin: the write path strips the
// fork-style prefix and the read loop treats one record as one bare DNS
// message.  Bare-framing conns are always datagram transports (DTLS).
func newBareConn(addr string, conn net.Conn, maxPipe int) *Conn {
	return newConnMode(addr, conn, maxPipe, true, true)
}

// newDatagramConn is the framed datagram twin: RFC 1035 §4.2.2 length
// prefix over UDP — the DTLCP line (GM/T 0128), whose ZJDNS framing is the
// fork-style Msg.Data.  Framing matches the stream conns, transport does
// not: the keepalive gate reads datagram, not bare.
func newDatagramConn(addr string, conn net.Conn, maxPipe int) *Conn {
	return newConnMode(addr, conn, maxPipe, false, true)
}

// newConnMode builds the pipelined conn; bare and datagram must be decided
// here, before the read loop starts.
func newConnMode(addr string, conn net.Conn, maxPipe int, bare, datagram bool) *Conn {
	if maxPipe <= 0 {
		maxPipe = config.DefaultMaxPipe
	}
	// Enable TCP keep-alive to detect dead connections without relying
	// solely on the read deadline, and to keep NAT/firewall bindings alive
	// during idle periods.
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
		_ = tcpConn.SetNoDelay(true) // disable Nagle for splitguard small-segment writes
	}
	c := &Conn{
		conn:     conn,
		addr:     addr,
		inflight: make(map[uint16]*pending),
		capacity: make(chan struct{}, maxPipe),
		maxPipe:  int32(maxPipe),

		segmentSize: 0,
		bare:        bare,
		datagram:    datagram,
	}
	c.lastUsed.Store(log.NowUnix())
	c.nextID.Store(rand.Uint32()) //nolint:gosec // G404: DNS message ID — not cryptographic
	go c.readLoop()
	return c
}

// SetSegmentation configures TCP DNS message segmentation for this connection.
// segSize=0 disables segmentation (normal Write).
func (c *Conn) SetSegmentation(segSize int) {
	c.writeMu.Lock()
	c.segmentSize = segSize
	c.writeMu.Unlock()
}

// Exchange sends a DNS message over the pipelined connection and waits for
// its matching response, keyed by the query ID. The connection is shared:
// concurrent Exchanges on the same Conn are multiplexed (RFC 7766 §7).
func (c *Conn) Exchange(ctx context.Context, msg *dns.Msg) (response *dns.Msg, err error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	// RFC 7828 §3.2.1: signal keepalive on the pooled stream exchange — the
	// option rides the query (OPTION-LENGTH 0, no TIMEOUT), and the
	// advertisement in the response is honoured below.  Non-pooled fallback
	// exchanges never reach here: their connection closes after one query,
	// so keepalive would be meaningless.  The option is connection-scoped,
	// not message-scoped (RFC 7828 §3.3.1): popped again before returning —
	// the fan-out callers re-send the same Msg to other lines.  The
	// attach is idempotent, so an option the CALLER attached predates this
	// exchange and is not ours to remove.  The gate is the TRANSPORT, not
	// the framing: UDP conns (DTLS per RFC 8094 — bare-recorded, DTLCP per
	// GM/T 0128 — length-prefixed) must not carry it, stream conns attach
	// it.
	kaAttached := false
	if !c.datagram {
		kaAttached = !edns.QueryTCPKeepalive(msg)
		edns.AttachTCPKeepalive(msg)
	}
	// msg.ID was rewritten to a tracking ID and Pack() captured it in
	// msg.Data.  On failure the caller falls back to a transport that
	// reuses msg.Data without re-Packing (miekg's Exchange) — a stale
	// tracking-ID wire would then be sent under the restored original
	// msg.ID, and the response check fails with an ID mismatch.  Drop the
	// stale wire so the fallback re-Packs with the true msg.ID.
	defer func() {
		if err != nil {
			msg.Data = nil
		}
		if kaAttached {
			for i, o := range msg.Pseudo {
				if _, ok := o.(*dns.TCPKEEPALIVE); ok {
					msg.Pseudo = append(msg.Pseudo[:i], msg.Pseudo[i+1:]...)
					break
				}
			}
		}
	}()
	select {
	case c.capacity <- struct{}{}:
		c.inFlight.Add(1)
		c.lastUsed.Store(log.NowUnix())
		defer func() {
			c.inFlight.Add(-1)
			<-c.capacity
			c.afterExchange()
		}()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if c.closed.Load() {
		return nil, ErrConnClosed
	}

	originalID := msg.ID
	trackingID := uint16(c.nextID.Add(1) & dnsIDMask)
	msg.ID = trackingID

	err = msg.Pack()
	// The fork-style packed Msg.Data — 2-byte length prefix + body — is the
	// TCP frame itself; no separate framing buffer is needed.
	msgData := msg.Data
	msg.ID = originalID
	if err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}

	// Safety assertion checked before taking the lock: any valid DNS message
	// after Pack() has at least 12 bytes (the DNS header) behind the length
	// prefix, so this is never reached in practice. It must not return while
	// holding c.mu — that would deadlock every subsequent Exchange on this
	// connection.
	if len(msgData) < dns.MsgPrefixSize+2 {
		return nil, fmt.Errorf("msgData too small for trackingID update: %d bytes", len(msgData))
	}

	resultCh := make(chan *dns.Msg, 1)
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return nil, ErrConnClosed
	}
	// Detect trackingID collision after wrap-around (every 65536 queries).
	// Advance past any in-flight ID to avoid orphaning the old query.
	// Iteration limit is bounded: at most maxPipe in-flight IDs exist,
	// so the loop will find a free slot within at most maxPipe iterations.
	origTrackingID := trackingID
	for c.inflight[trackingID] != nil {
		trackingID = uint16(c.nextID.Add(1) & dnsIDMask)
	}
	if trackingID != origTrackingID {
		// The ID lives in the frame body behind Msg.Data's length prefix.
		binary.BigEndian.PutUint16(msgData[dns.MsgPrefixSize:], trackingID)
	}
	c.inflight[trackingID] = &pending{resultCh: resultCh}
	// RFC 7766 §7: store question to verify response matches.
	if len(msg.Question) > 0 {
		q := msg.Question[0]
		c.inflight[trackingID].qname = q.Header().Name
		c.inflight[trackingID].qtype = dns.RRToType(q)
		c.inflight[trackingID].qclass = q.Header().Class
	}
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		if c.inflight != nil {
			delete(c.inflight, trackingID)
		}
		c.mu.Unlock()
		// Drain orphaned response that may have arrived after ctx cancellation.
		select {
		case orphan := <-resultCh:
			if orphan != nil {
				msgpool.DefaultMessage.Put(orphan)
			}
		default:
		}
	}()

	// Bound the write: a stalled peer with a full receive window blocks the
	// write (and, behind writeMu, every queued query on this connection)
	// until the readLoop's 60s idle timeout closes it. The deadline set and
	// zero-restore live INSIDE the writeMu critical section: a concurrent
	// Exchange must not have its deadline wiped by another's deferred
	// restore while it is still writing — serialized under the lock
	// each exchange sets, writes, and clears its own deadline in turn.
	c.writeMu.Lock()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetWriteDeadline(deadline)
	}
	// Bare framing (RFC 8094 §3.3) writes the message without the
	// fork-style prefix; segmentation still applies to the message bytes.
	payload := msgData
	if c.bare {
		payload = msgData[dns.MsgPrefixSize:]
	}
	_, writeErr := zdnsutil.WriteTCPMsgSegmented(c.conn, payload, c.segmentSize)
	_ = c.conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	if writeErr != nil {
		c.close()
		return nil, errors.Join(ErrWriteFailed, writeErr)
	}

	select {
	case resp := <-resultCh:
		if resp == nil {
			return nil, ErrConnClosed
		}
		// RFC 7828 §3.2.2: honour the upstream's keepalive advertisement.
		c.applyKeepalive(resp)
		resp.ID = originalID
		return resp, nil
	case <-ctx.Done():
		// Only cancel this query, not the connection.
		// The deferred cleanup unlinks trackingID; late
		// responses are discarded by readLoop's default branch.
		return nil, ctx.Err()
	}
}

func (c *Conn) readLoop() {
	defer zdnsutil.HandlePanic("client reader")
	defer c.close()

	var lengthBuf [zdnsutil.DNSFramePrefixLen]byte

	for {
		// The idle read deadline doubles as the in-flight response wait cap,
		// so an honoured keepalive advertisement (RFC 7828 §3.2.2 — an idle
		// timeout, not a response timeout) only applies while the connection
		// has nothing in flight: a shorter advertisement must never clip a
		// slow answer.
		idle := config.DefaultTCPPoolIdleTimeout
		if ka := c.keepaliveTimeout.Load(); ka > 0 && c.inFlightCount() == 0 {
			idle = time.Duration(ka)
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(idle))

		if c.bare {
			bufPtr := bareBufPool.Get().(*[]byte)
			n, err := c.conn.Read((*bufPtr)[dns.MsgPrefixSize:])
			if err != nil {
				// EOF is the normal close; everything else is logged.
				if !errors.Is(err, io.EOF) && log.IsDebug() {
					log.Debugf("TCPPOOL: read record from %s failed: %v", c.addr, err)
				}
				clear((*bufPtr)[:dns.MsgPrefixSize+n])
				bareBufPool.Put(bufPtr)
				return
			}
			c.deliverBare(bufPtr, n)
			continue
		}

		if _, err := io.ReadFull(c.conn, lengthBuf[:]); err != nil {
			if !errors.Is(err, io.EOF) {
				if log.IsDebug() {
					log.Debugf("TCPPOOL: read length from %s failed: %v", c.addr, err)
				}
			}
			return
		}
		msgLen := binary.BigEndian.Uint16(lengthBuf[:])
		if msgLen == 0 {
			if log.IsDebug() {
				log.Debugf("TCPPOOL: invalid message length %d from %s", msgLen, c.addr)
			}
			return
		}

		// The frame (length prefix + body) is read into one buffer so the
		// delivered resp.Data is fork-style: what Unpack expects.
		frameBuf := msgpool.DefaultBuffer.Get()
		var frame []byte
		pooled := zdnsutil.DNSFramePrefixLen+int(msgLen) <= len(frameBuf)
		if pooled {
			frame = frameBuf[:zdnsutil.DNSFramePrefixLen+int(msgLen)]
		} else {
			msgpool.DefaultBuffer.Put(frameBuf)
			frame = make([]byte, zdnsutil.DNSFramePrefixLen+int(msgLen))
		}
		copy(frame, lengthBuf[:])
		if _, err := io.ReadFull(c.conn, frame[zdnsutil.DNSFramePrefixLen:]); err != nil {
			if pooled {
				msgpool.DefaultBuffer.Put(frameBuf)
			}
			if log.IsDebug() {
				log.Debugf("TCPPOOL: read body from %s failed: %v", c.addr, err)
			}
			return
		}

		resp := msgpool.DefaultMessage.Get()
		resp.Data = frame
		if err := resp.Unpack(); err != nil {
			if pooled {
				msgpool.DefaultBuffer.Put(frameBuf)
			}
			if log.IsDebug() {
				log.Debugf("TCPPOOL: unpack from %s failed: %v", c.addr, err)
			}
			resp.Data = nil
			msgpool.DefaultMessage.Put(resp)
			continue
		}
		// Detach resp.Data from the pooled buffer before returning it,
		// otherwise the message carries a dangling pointer to zeroed memory.
		// NOTE: resp.Data=nil before buffer Put relies on miekg/dns copy-based
		// Unpack. A future zero-copy parser would corrupt pooled responses.
		resp.Data = nil
		if pooled {
			msgpool.DefaultBuffer.Put(frameBuf)
		}

		c.dispatchResponse(resp)
	}
}

// dispatchResponse matches resp against the in-flight pending and delivers
// it (RFC 7766 §7: question verify; verify+deliver atomic under the RLock).
// The caller has detached resp.Data from its wire buffer and released it.
func (c *Conn) dispatchResponse(resp *dns.Msg) {
	c.mu.RLock()
	pq, ok := c.inflight[resp.ID]
	c.mu.RUnlock()
	// RFC 7766 §7: verify response question matches the query. A
	// qdcount=0 response to a question-bearing query is a mismatch —
	// a stale or forged datagram must not match on ID alone.
	if ok && len(resp.Question) == 0 {
		ok = false
	}
	if ok {
		rq := resp.Question[0]
		if !dns.EqualName(rq.Header().Name, pq.qname) || dns.RRToType(rq) != pq.qtype || rq.Header().Class != pq.qclass {
			ok = false
		}
	}
	if ok {
		// Re-verify the pending is still registered and deliver UNDER
		// the RLock: Exchange's deferred cleanup (ctx cancellation)
		// deletes+drains under the write lock, so holding the RLock
		// across the (non-blocking, buffered) send makes verify+deliver
		// atomic — a late response can no longer land on a purged
		// channel and leak a pooled *dns.Msg.
		c.mu.RLock()
		pq2, still := c.inflight[resp.ID]
		if !still || pq2 != pq {
			c.mu.RUnlock()
			msgpool.DefaultMessage.Put(resp)
		} else {
			select {
			case pq.resultCh <- resp:
			default:
				msgpool.DefaultMessage.Put(resp)
			}
			c.mu.RUnlock()
		}
	} else {
		resp.Data = nil
		msgpool.DefaultMessage.Put(resp)
	}
}

// deliverBare frames one record read by the bare loop (RFC 8094 §3.3; a
// legacy framed record is accepted too), unpacks it, and hands it to the
// shared verify+deliver path.  bufPtr goes back to bareBufPool on every
// exit, resp.Data detached before release.
func (c *Conn) deliverBare(bufPtr *[]byte, n int) {
	b := *bufPtr
	resp := msgpool.DefaultMessage.Get()
	if err := zdnsutil.UnpackDTLSRecord(resp, b, n); err != nil {
		if log.IsDebug() {
			log.Debugf("TCPPOOL: record unpack from %s failed: %v", c.addr, err)
		}
		msgpool.DefaultMessage.Put(resp)
		clear(b[:dns.MsgPrefixSize+n])
		bareBufPool.Put(bufPtr)
		return
	}
	clear(b[:dns.MsgPrefixSize+n])
	bareBufPool.Put(bufPtr)
	c.dispatchResponse(resp)
}

// applyKeepalive honours the upstream's edns-tcp-keepalive advertisement
// (RFC 7828 §3.2.2): a positive TIMEOUT overrides the idle read deadline —
// the armed one is replaced on the next idle arm (readLoop iteration or
// afterExchange) rather than mid-read, so a short advertisement never clips
// an outstanding answer; a TIMEOUT of 0 asks for the connection to be closed
// once the outstanding exchanges have drained.  A response without the
// option keeps the current behaviour (RFC 7766 default handling).
func (c *Conn) applyKeepalive(resp *dns.Msg) {
	units, ok := edns.AdvertisedKeepalive(resp)
	if !ok {
		return
	}
	if units == 0 {
		if log.IsDebug() {
			log.Debugf("TCPPOOL: %s requested keepalive close (RFC 7828 §3.2.2) — draining", c.addr)
		}
		c.keepaliveTimeout.Store(keepaliveCloseIdle)
		c.closeWhenDrained()
		return
	}
	c.keepaliveTimeout.Store(int64(time.Duration(units) * 100 * time.Millisecond))
}

// afterExchange runs when one exchange fully drains: close the connection
// when the upstream requested it (RFC 7828 §3.2.2 TIMEOUT=0), and otherwise
// re-arm the honoured idle deadline immediately — the readLoop may sit in a
// read armed with the previous (up to 60s) idle timeout, and a shorter
// advertisement must take effect without waiting for it to expire.
func (c *Conn) afterExchange() {
	ka := c.keepaliveTimeout.Load()
	switch {
	case ka == keepaliveCloseIdle:
		c.closeWhenDrained()
	case ka > 0:
		if c.inFlightCount() == 0 && !c.closed.Load() {
			_ = c.conn.SetReadDeadline(time.Now().Add(time.Duration(ka)))
		}
	}
}

// closeWhenDrained closes the connection once no exchange is in flight —
// the RFC 7828 §3.2.2 close is deferred so outstanding responses are still
// delivered to their waiters.  Called from exchange completion paths, where
// this exchange's own in-flight slot is already released.
func (c *Conn) closeWhenDrained() {
	if c.inFlightCount() == 0 {
		c.close()
	}
}

func (c *Conn) close() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = c.conn.Close()

		c.mu.Lock()
		for _, pq := range c.inflight {
			select {
			case pq.resultCh <- nil:
			default:
			}
		}
		c.inflight = make(map[uint16]*pending)
		c.mu.Unlock()
	})
}

// IsFull reports whether the connection is at its maximum in-flight query
// capacity OR the upstream has requested a keepalive close (RFC 7828
// §3.2.2 TIMEOUT=0) — either way the pool must not select it for new
// queries.  Uses an atomic counter to avoid the racy len(channel) call.
func (c *Conn) IsFull() bool {
	return c.inFlight.Load() >= c.maxPipe || c.keepaliveTimeout.Load() == keepaliveCloseIdle
}

// IsDead reports whether the connection has been closed.
func (c *Conn) IsDead() bool {
	return c.closed.Load()
}

// inFlightCount is the pool's eviction "busy" signal.
func (c *Conn) inFlightCount() int32 { return c.inFlight.Load() }

// lastUsedAt is the pool's LRU eviction key.
func (c *Conn) lastUsedAt() int64 { return c.lastUsed.Load() }

// poolKey is the key the connection is filed under in its pool.
func (c *Conn) poolKey() string { return c.addr }

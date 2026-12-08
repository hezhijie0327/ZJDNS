// UDPConn: one connected UDP socket shared by pipelined queries — the
// exchange paths (plain and spoofguard multi-read collect), the read loop,
// and the packet buffer pool.

package pool

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ipttl"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

// CollectPacket is one datagram delivered to a collect-mode caller, carrying
// the IP-layer TTL/HopLimit captured by readLoop (0 when unavailable).
// Release must be called exactly once after Data is consumed (the caller
// copies it out — processPacket's copyData — before releasing).
type CollectPacket struct {
	Data    []byte
	TTL     uint8
	Release func()
}

// udpPending is one in-flight query awaiting its response.
type udpPending struct {
	// resultCh carries the raw response payload (ownership transferred)
	// together with the datagram's captured IP TTL — the struct travels on
	// the channel so the pairing cannot race a second datagram.
	resultCh  chan udpResult
	collectCh chan CollectPacket // buffered multi-packet channel for collect mode
}

// udpResult is one delivered single-read datagram; data == nil marks a
// connection close.
type udpResult struct {
	data []byte
	ttl  uint8
}

// UDPConn is a connected UDP socket shared by concurrent queries.
type UDPConn struct {
	conn      net.Conn
	capture   *ipttl.Capture // TTL/HopLimit capture; nil when unsupported
	addr      string
	writeMu   sync.Mutex
	mu        sync.RWMutex
	inflight  map[MatchKey]*udpPending
	capacity  chan struct{}
	inFlight  atomic.Int32
	nextID    atomic.Uint32
	lastUsed  atomic.Int64 // log.NowUnix() of the last query — LRU eviction key
	maxPipe   int32
	closed    atomic.Bool
	closeOnce sync.Once

	extractKey  keyExtractor // response → match key
	idleTimeout time.Duration
}

// udpPendingPool recycles the per-exchange pending entry and its resultCh.
// A recycled channel is quiescent and empty when pooled: the in-flight
// entry is deleted under the write lock (Exchange cleanup, close) before
// the pool put, and readLoop delivers only while the entry is registered —
// so no send can race a reuse.  Collect-mode pendings are NOT recycled
// (close() closes collectCh channels; collect mode is the rare spoofguard
// path).
var udpPendingPool = sync.Pool{
	New: func() any { return &udpPending{resultCh: make(chan udpResult, 1)} },
}

// retransmitTimerPool recycles the per-exchange retransmit timer — see
// Exchange.  Timers are returned stopped; Go 1.23+ guarantees a stopped
// timer's channel never carries a stale value, so pooling needs no drain.
var retransmitTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(config.DefaultUDPRetransmitInterval)
		t.Stop()
		return t
	},
}

// newUDPConn wraps a connected UDP socket in a UDPConn and starts its read
// loop.  wantTTL enables IP TTL/HopLimit capture for the read loop:
// ipttl.New is a one-time socket setup with a per-read control-message cost,
// so sockets for upstreams that never consume TTL skip it entirely.  The
// capture stays nil on platforms without control-message support (e.g.
// Windows) or on non-UDP sockets.
func newUDPConn(addr string, conn net.Conn, maxPipe int, wantTTL bool, extractKey keyExtractor) *UDPConn {
	var capture *ipttl.Capture
	if wantTTL {
		if udpConn, ok := conn.(*net.UDPConn); ok {
			capture = ipttl.New(udpConn)
		}
	}
	c := &UDPConn{
		conn:        conn,
		capture:     capture,
		addr:        addr,
		inflight:    make(map[MatchKey]*udpPending),
		capacity:    make(chan struct{}, maxPipe),
		maxPipe:     int32(maxPipe), //nolint:gosec // G115: bounded by DefaultMaxPipe (16)
		extractKey:  extractKey,
		idleTimeout: config.DefaultUDPPoolIdleTimeout,
	}
	// Random ID-space offset per socket (mirrors tcp_conn): a fresh socket
	// starting at ID 1 makes the first 65k queries predictable to an
	// off-path spoofer that learns the socket's creation time.
	c.nextID.Store(rand.Uint32()) //nolint:gosec // G404: DNS message ID — not cryptographic
	c.lastUsed.Store(log.NowUnix())
	go c.readLoop()
	return c
}

func acquireRetransmitTimer() *time.Timer {
	t := retransmitTimerPool.Get().(*time.Timer)
	t.Reset(config.DefaultUDPRetransmitInterval)
	return t
}

func releaseRetransmitTimer(t *time.Timer) {
	t.Stop()
	retransmitTimerPool.Put(t)
}

// acquirePacketBuf returns a payload buffer of at least n bytes and the
// release func that must be called exactly once after the payload has been
// consumed (read, decrypted, unpacked).  The release closure does not clear
// the buffer — the no-clear discipline and its safety argument are shared
// with releasePacketBuf (see its comment).
func acquirePacketBuf(n int) (packet []byte, release func()) {
	switch {
	case n <= packetBufSmall:
		bp := packetBufSmallPool.Get().(*[]byte)
		return (*bp)[:n], func() { packetBufSmallPool.Put(bp) }
	case n <= packetBufMedium:
		bp := packetBufMediumPool.Get().(*[]byte)
		return (*bp)[:n], func() { packetBufMediumPool.Put(bp) }
	case n <= packetBufLarge:
		bp := packetBufLargePool.Get().(*[]byte)
		return (*bp)[:n], func() { packetBufLargePool.Put(bp) }
	default:
		b := make([]byte, n)
		return b, func() {}
	}
}

// ReleaseUDPPayload returns a pooled payload buffer to its tier.  Used by
// result-channel consumers that received the raw slice (collect-mode callers
// use CollectPacket.release instead).
func ReleaseUDPPayload(packet []byte) { releasePacketBuf(packet) }

// releasePacketBuf returns a pooled payload buffer to its tier, keyed by
// capacity class.  Heap buffers (cap not matching a tier) are left for the GC.
// No clear: the only writer (readLoop's copy) always fills the consumed
// range [0:n] before delivery, and the slice length bounds every reader to
// n — clearing would add a memset of up to 16KB per released packet on the
// large tier, same reasoning as spillfile's block buffers.  acquirePacketBuf's
// release closures (the collect path) skip the clear for the same reason:
// the identical overwrite-before-delivery and length-bounded-reader argument
// holds for every datagram they hand out.
func releasePacketBuf(packet []byte) {
	switch cap(packet) {
	case packetBufSmall:
		bp := &packet
		*bp = (*bp)[:packetBufSmall]
		packetBufSmallPool.Put(bp)
	case packetBufMedium:
		bp := &packet
		*bp = (*bp)[:packetBufMedium]
		packetBufMediumPool.Put(bp)
	case packetBufLarge:
		bp := &packet
		*bp = (*bp)[:packetBufLarge]
		packetBufLargePool.Put(bp)
	}
}

// NextID returns the next DNS message ID for this connection, skipping 0.
// Plain-DNS callers rewrite their query ID to it, making in-flight IDs unique
// per socket (response demultiplexing key).
func (c *UDPConn) NextID() uint16 {
	id := uint16(c.nextID.Add(1)) //nolint:gosec // G115: intentional wraparound of the DNS ID space
	for id == 0 {
		id = uint16(c.nextID.Add(1)) //nolint:gosec // G115: intentional wraparound of the DNS ID space
	}
	return id
}

// Exchange sends payload and waits for the response whose extracted match key
// equals matchKey.  The returned slice is owned by the caller; ttl is the
// winning datagram's captured IP TTL (0 when the socket has no TTL capture).
func (c *UDPConn) Exchange(ctx context.Context, payload []byte, matchKey MatchKey) (data []byte, ttl uint8, err error) {
	select {
	case c.capacity <- struct{}{}:
		c.inFlight.Add(1)
		c.lastUsed.Store(log.NowUnix())
		defer func() {
			c.inFlight.Add(-1)
			<-c.capacity
		}()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}

	if c.closed.Load() {
		return nil, 0, ErrConnClosed
	}

	p := udpPendingPool.Get().(*udpPending)
	p.collectCh = nil
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		udpPendingPool.Put(p)
		return nil, 0, ErrConnClosed
	}
	if _, dup := c.inflight[matchKey]; dup {
		c.mu.Unlock()
		// Match-key collision (2^-96 for DNSCrypt nonces, ID reuse for plain
		// DNS after 65536 queries) — fail the new query; the caller retries
		// on a fresh connection.
		udpPendingPool.Put(p)
		return nil, 0, ErrKeyCollision
	}
	c.inflight[matchKey] = p
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.inflight, matchKey)
		c.mu.Unlock()
		// Drain an orphaned response that arrived after ctx cancellation and
		// return the tiered-pool payload buffer.  Empty data marks a
		// connection close — nothing to release.
		select {
		case resp := <-p.resultCh:
			if resp.data != nil {
				ReleaseUDPPayload(resp.data)
			}
		default:
		}
		udpPendingPool.Put(p)
	}()

	// Serialise writes: UDP datagrams are atomic, but concurrent Write calls
	// on one socket must not interleave (kernel treats each Write as one
	// datagram, yet the Go netpoll path is only safe under serialisation).
	// payload is fork-style Msg.Data (2-byte length prefix) — the datagram
	// itself starts at MsgPrefixSize.
	c.writeMu.Lock()
	_, err = c.conn.Write(payload[dns.MsgPrefixSize:])
	c.writeMu.Unlock()
	if err != nil {
		c.close()
		return nil, 0, errors.Join(ErrWriteFailed, err)
	}

	// Retransmit the datagram when the silence window expires without a
	// response — a single lost packet otherwise stalls the query until the
	// full context deadline (RFC 1035 §4.2.1).  The retransmit reuses the
	// same tracking ID, so the (possibly duplicate) response still matches
	// the registered in-flight key.  The timer comes from a pool: Go 1.23+
	// timer semantics (unbuffered channel, no stale-value race) make
	// Reset-after-Stop safe without draining.
	retransmitTimer := acquireRetransmitTimer()
	defer releaseRetransmitTimer(retransmitTimer)
	retransmits := 0
	for {
		select {
		case resp := <-p.resultCh:
			if resp.data == nil {
				return nil, 0, ErrConnClosed
			}
			return resp.data, resp.ttl, nil
		case <-ctx.Done():
			// Only cancel this query, not the connection; the deferred cleanup
			// unlinks the match key and drains a late response.
			return nil, 0, ctx.Err()
		case <-retransmitTimer.C:
			if retransmits >= config.DefaultUDPRetransmitCount {
				// Retransmit budget exhausted — wait out the deadline for a
				// late response (a retry storm on a dead server is worse than
				// the wait).
				select {
				case resp := <-p.resultCh:
					if resp.data == nil {
						return nil, 0, ErrConnClosed
					}
					return resp.data, resp.ttl, nil
				case <-ctx.Done():
					return nil, 0, ctx.Err()
				}
			}
			retransmits++
			c.writeMu.Lock()
			_, err = c.conn.Write(payload[dns.MsgPrefixSize:])
			c.writeMu.Unlock()
			if err != nil {
				c.close()
				return nil, 0, errors.Join(ErrWriteFailed, err)
			}
			retransmitTimer.Reset(config.DefaultUDPRetransmitInterval)
		}
	}
}

// ExchangeCollect is like Exchange but the caller receives every response
// matching matchKey — the inflight entry is NOT deleted after the first
// packet.  The caller must call ReleaseCollect when done to clean up.
// collectCh is buffered at 4 slots (2 EDNS candidates + non-EDNS fallback +
// one overflow); packets beyond that are silently dropped.
func (c *UDPConn) ExchangeCollect(ctx context.Context, payload []byte, matchKey MatchKey) (<-chan CollectPacket, error) {
	select {
	case c.capacity <- struct{}{}:
		c.inFlight.Add(1)
		c.lastUsed.Store(log.NowUnix())
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if c.closed.Load() {
		c.inFlight.Add(-1)
		<-c.capacity
		return nil, ErrConnClosed
	}

	collectCh := make(chan CollectPacket, 4)
	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		c.inFlight.Add(-1)
		<-c.capacity
		return nil, ErrConnClosed
	}
	if _, dup := c.inflight[matchKey]; dup {
		c.mu.Unlock()
		c.inFlight.Add(-1)
		<-c.capacity
		return nil, ErrKeyCollision
	}
	c.inflight[matchKey] = &udpPending{collectCh: collectCh}
	c.mu.Unlock()

	// Serialise writes.
	c.writeMu.Lock()
	_, err := c.conn.Write(payload[dns.MsgPrefixSize:])
	c.writeMu.Unlock()
	if err != nil {
		c.close()
		c.mu.Lock()
		delete(c.inflight, matchKey)
		c.mu.Unlock()
		drainCollectCh(collectCh)
		c.inFlight.Add(-1)
		<-c.capacity
		return nil, errors.Join(ErrWriteFailed, err)
	}
	return collectCh, nil
}

// WriteQuery re-sends payload under the write lock — the collect-mode
// retransmit path (the round's original write happened inside
// ExchangeCollect).
func (c *UDPConn) WriteQuery(payload []byte) error {
	if c.closed.Load() {
		return ErrConnClosed
	}
	c.writeMu.Lock()
	_, err := c.conn.Write(payload[dns.MsgPrefixSize:])
	c.writeMu.Unlock()
	return err
}

// ReleaseCollect unregisters matchKey, returns the queued collect packets'
// payload buffers to their tier pools, and releases the capacity slot held by
// an ExchangeCollect caller (without the drain, up to 4 pooled buffers leak
// per collect round).  The entry is removed under the lock, so readLoop can
// no longer deliver to it; draining outside the lock cannot race a new
// delivery.
func (c *UDPConn) ReleaseCollect(matchKey MatchKey) {
	c.mu.Lock()
	p := c.inflight[matchKey]
	delete(c.inflight, matchKey)
	c.mu.Unlock()
	if p != nil && p.collectCh != nil {
		drainCollectCh(p.collectCh)
	}
	c.inFlight.Add(-1)
	<-c.capacity
}

// readLoop reads datagrams, routes them by the extracted match key and
// transfers buffer ownership to the waiting caller.  Idle connections
// (nothing in flight past idleTimeout) are closed for recycling.
func (c *UDPConn) readLoop() {
	defer zdnsutil.HandlePanic("UDP pool reader")
	defer c.close()

	// Read buffer: 16KB covers every realistic DNS response — DNSSEC-signed
	// referrals rarely exceed 8KB, oversized responses trigger TC and are
	// retried over TCP.  Sizing at the 64KB max UDP payload would cost 4x
	// the memory per connection, and recursive resolution holds one
	// connection per authoritative server.
	buf := make([]byte, packetBufLarge) // one allocation per conn

	for {
		_ = c.conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
		var n int
		var ttl uint8
		var err error
		// Read into buf[MsgPrefixSize:] — the delivered packet is fork-style
		// Msg.Data: 2-byte length prefix + datagram (see packet assembly below).
		if c.capture != nil {
			n, ttl, err = c.capture.ReadFrom(buf[dns.MsgPrefixSize:])
			if errors.Is(err, ipttl.ErrNoControlMessage) {
				// Datagram received without TTL metadata — keep the packet,
				// TTL stays 0 (callers treat it as not confident).
				err = nil
			}
		} else {
			n, err = c.conn.Read(buf[dns.MsgPrefixSize:])
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				c.mu.RLock()
				idle := len(c.inflight) == 0
				c.mu.RUnlock()
				if idle {
					return // recycle: the pool redials on demand
				}
				continue // queries still in flight — keep waiting
			}
			return
		}

		// Match-key extraction works on the raw datagram (the extractKey
		// implementations read the DNS header at fixed offsets).
		key, ok := c.extractKey(buf[dns.MsgPrefixSize : dns.MsgPrefixSize+n])
		if !ok {
			continue // not a response for any of our queries — drop
		}
		// Lookup AND delivery under RLock: close() closes collectChs under the
		// write lock, so a send can never race a closed channel.
		c.mu.RLock()
		p, ok := c.inflight[key]
		if !ok {
			c.mu.RUnlock()
			continue // response for a query we no longer track — drop
		}

		// Copy the payload out of the read buffer — the waiter decrypts/
		// unpacks asynchronously and owns the returned slice.  The release
		// func travels with the data; result-channel consumers call
		// releasePacketBuf by capacity class.  The packet is delivered in
		// fork-style Msg.Data form: length prefix filled, datagram at [2:].
		packet, release := acquirePacketBuf(dns.MsgPrefixSize + n)
		binary.BigEndian.PutUint16(packet, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		copy(packet[dns.MsgPrefixSize:], buf[dns.MsgPrefixSize:dns.MsgPrefixSize+n])

		// Collect mode: deliver every matching packet; the caller runs a
		// multi-read loop (spoofguard) and calls ReleaseCollect to clean up.
		if p.collectCh != nil {
			select {
			case p.collectCh <- CollectPacket{Data: packet, TTL: ttl, Release: release}:
			default:
				// collectCh full (4 candidates already queued) — drop.
				release()
			}
			c.mu.RUnlock()
			continue
		}

		select {
		case p.resultCh <- udpResult{data: packet, ttl: ttl}:
		default:
			// Waiter already gave up (ctx cancelled) — drop.
			release()
		}
		c.mu.RUnlock()
	}
}

// close terminates the connection and wakes all waiters with nil.
func (c *UDPConn) close() {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = c.conn.Close()
		c.mu.Lock()
		for _, p := range c.inflight {
			if p.collectCh != nil {
				// Collect-mode waiters block on collectCh — closing it wakes
				// them (the !ok branch in executeUDPCollect) instead of
				// letting them burn the budget on a dead socket.
				close(p.collectCh)
			} else {
				select {
				case p.resultCh <- udpResult{}:
				default:
				}
			}
		}
		c.inflight = make(map[MatchKey]*udpPending)
		c.mu.Unlock()
	})
}

// IsDead reports whether the connection has been closed.
func (c *UDPConn) IsDead() bool { return c.closed.Load() }

// Capture returns the TTL/HopLimit capture wrapper, or nil when the platform
// or socket type does not support control-message reads.
func (c *UDPConn) Capture() *ipttl.Capture { return c.capture }

// IsFull reports whether the connection has reached its in-flight cap.
func (c *UDPConn) IsFull() bool { return c.inFlight.Load() >= c.maxPipe }

// inFlightCount is the pool's eviction "busy" signal.
func (c *UDPConn) inFlightCount() int32 { return c.inFlight.Load() }

// lastUsedAt is the pool's LRU eviction key.
func (c *UDPConn) lastUsedAt() int64 { return c.lastUsed.Load() }

// poolKey is the key the connection is filed under in its pool.
func (c *UDPConn) poolKey() string { return c.addr }

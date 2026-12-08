package pool

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
)

// fakeUDPServer echoes a response whose first two bytes are the request's
// first two bytes (the match key), optionally with jitter to force out-of-
// order replies.  It can also inject datagrams that match nothing in flight.
type fakeUDPServer struct {
	conn     net.PacketConn
	jitter   time.Duration
	injected atomic.Int64
}

// envWire wraps a payload into the fork-style envelope the pool exchanges:
// 2-byte big-endian length prefix + payload.
func envWire(payload []byte) []byte {
	out := make([]byte, dns.MsgPrefixSize+len(payload))
	binary.BigEndian.PutUint16(out, uint16(len(payload))) //nolint:gosec // G115: test payload — bounded
	copy(out[dns.MsgPrefixSize:], payload)
	return out
}

// body returns the datagram behind the envelope prefix.
func body(resp []byte) []byte { return resp[dns.MsgPrefixSize:] }

func startFakeUDPServer(t *testing.T, jitter time.Duration) (srv *fakeUDPServer, addr string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &fakeUDPServer{conn: conn, jitter: jitter}
	go func() {
		buf := make([]byte, 2048)
		for {
			_, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			key := make([]byte, 2)
			copy(key, buf[:2])
			go func() {
				if s.jitter > 0 {
					// Floor of 5ms: the CtxCancel test relies on responses
					// NEVER arriving inside its 2ms context.
					time.Sleep(time.Duration(5+rand.IntN(int(s.jitter/time.Millisecond))) * time.Millisecond) //nolint:gosec // G404: test-only jitter
				}
				// Echo key + 'R' marker.
				resp := make([]byte, 3)
				copy(resp, key)
				resp[2] = 'R'
				_, _ = conn.WriteTo(resp, addr)
			}()
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return s, conn.LocalAddr().String()
}

func testKeyExtractor(payload []byte) (MatchKey, bool) { return PlainKey(payload) }

func newTestUDPConn(t *testing.T, addr string) *UDPConn {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c := &UDPConn{
		conn:        conn,
		addr:        addr,
		inflight:    make(map[MatchKey]*udpPending),
		capacity:    make(chan struct{}, 16),
		maxPipe:     16,
		extractKey:  testKeyExtractor,
		idleTimeout: 2 * time.Second,
	}
	go c.readLoop()
	t.Cleanup(c.close)
	return c
}

// TestUDPConn_Multiplex verifies concurrent queries on one socket each get
// their own response (routed by match key).
func TestUDPConn_Multiplex(t *testing.T) {
	_, addr := startFakeUDPServer(t, 5*time.Millisecond)
	c := newTestUDPConn(t, addr)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		key := fmt.Sprintf("%02d", i)
		wg.Go(func() {
			resp, _, err := c.Exchange(context.Background(), envWire([]byte(key+"query")), asciiKey(key))
			if err != nil {
				errs <- err
				return
			}
			if b := body(resp); string(b[:2]) != key || b[2] != 'R' {
				errs <- fmt.Errorf("query %s got response %q", key, resp)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestUDPConn_UnknownDatagramDropped verifies a datagram whose key matches no
// in-flight query is dropped and does not disturb the waiting query.
func TestUDPConn_UnknownDatagramDropped(t *testing.T) {
	s, addr := startFakeUDPServer(t, 0)
	c := newTestUDPConn(t, addr)

	// Inject an orphan datagram before the real query.
	_, _ = s.conn.WriteTo([]byte("99orphan"), c.conn.LocalAddr())
	s.injected.Add(1)

	resp, _, err := c.Exchange(context.Background(), envWire([]byte("01query")), asciiKey("01"))
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if b := body(resp); string(b[:2]) != "01" || b[2] != 'R' {
		t.Fatalf("got response %q, want routed response for key 01", resp)
	}
}

// TestUDPConn_CtxCancelLeavesSocketUsable verifies a cancelled query unlinks
// its key and a subsequent query on the same socket still works (the late
// response to the cancelled query is drained, not delivered).
func TestUDPConn_CtxCancelLeavesSocketUsable(t *testing.T) {
	_, addr := startFakeUDPServer(t, 20*time.Millisecond)
	c := newTestUDPConn(t, addr)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
	if _, _, err := c.Exchange(ctx, envWire([]byte("01query")), asciiKey("01")); err == nil {
		t.Fatal("short-ctx exchange should time out")
	}
	cancel()

	// The same key is reusable after cancellation; the late response must not
	// leak into the new query (it is drained by the deferred cleanup).
	time.Sleep(30 * time.Millisecond) // let the late response arrive
	resp, _, err := c.Exchange(context.Background(), envWire([]byte("01query")), asciiKey("01"))
	if err != nil {
		t.Fatalf("re-exchange: %v", err)
	}
	if b := body(resp); string(b[:2]) != "01" || b[2] != 'R' {
		t.Fatalf("got response %q, want response for key 01", resp)
	}
}

// TestUDPConn_SocketReuse verifies the same socket serves sequential queries
// (the readLoop keeps running, in-flight map stays clean).
func TestUDPConn_SocketReuse(t *testing.T) {
	_, addr := startFakeUDPServer(t, 0)
	c := newTestUDPConn(t, addr)

	for i := range 5 {
		key := fmt.Sprintf("%02d", i)
		resp, _, err := c.Exchange(context.Background(), envWire([]byte(key+"query")), asciiKey(key))
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if string(body(resp)[:2]) != key {
			t.Fatalf("exchange %d: got response for %q", i, resp)
		}
	}
	c.mu.RLock()
	left := len(c.inflight)
	c.mu.RUnlock()
	if left != 0 {
		t.Errorf("in-flight entries left after exchanges: %d", left)
	}
}

// TestUDPPool_AcquireReuses verifies the pool hands out the same socket for
// repeated acquires and dials at most once.
func TestUDPPool_AcquireReuses(t *testing.T) {
	_, addr := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 0, testKeyExtractor)

	var dials atomic.Int64
	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr, addr, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	if _, _, err := c1.Exchange(context.Background(), envWire([]byte("01query")), asciiKey("01")); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr, addr, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	if c1 != c2 {
		t.Error("second Acquire should reuse the first socket")
	}
	if dials.Load() != 1 {
		t.Errorf("dials = %d, want 1 (socket reused)", dials.Load())
	}
}

// TestUDPPool_ReapDead removes idle-recycled dead sockets and empty keys from
// the pool (H1): a socket closed by its readLoop stays pinned under its
// address key until ReapDead runs.
func TestUDPPool_ReapDead(t *testing.T) {
	_, addr1 := startFakeUDPServer(t, 0)
	_, addr2 := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 0, testKeyExtractor)

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	// Two keys, one live socket each.
	c1, err := p.Acquire(context.Background(), addr1, addr1, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr2, addr2, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	// Kill both sockets the way readLoop does — close() only, the pool never
	// hears about it.
	c1.close()
	c2.close()
	if !c1.IsDead() || !c2.IsDead() {
		t.Fatal("sockets should be dead after close")
	}

	p.ReapDead()

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.conns) != 0 {
		t.Errorf("ReapDead left %d keys behind, want 0", len(p.conns))
	}
	if len(p.dialing) != 0 {
		t.Errorf("dialing map should be empty, got %d entries", len(p.dialing))
	}
}

// TestUDPPool_ReapDeadKeepsLive keeps live sockets and prunes only dead ones
// within a mixed pool.
func TestUDPPool_ReapDeadKeepsLive(t *testing.T) {
	_, addr := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 0, testKeyExtractor)

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr, addr, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	// Second socket for the same key: cap 4 > 2, so both stay.
	if _, found := p.replaceDead(addr); found {
		t.Fatal("unexpected dead socket before any close")
	}
	dead := c1
	dead.close()
	// A fresh live socket — keep.
	if _, err := p.Acquire(context.Background(), addr, addr, false, dialFunc); err != nil {
		t.Fatalf("acquire live: %v", err)
	}

	p.ReapDead()

	p.mu.Lock()
	defer p.mu.Unlock()
	conns := p.conns[addr]
	if len(conns) == 0 {
		t.Fatal("live socket must survive ReapDead")
	}
	for _, c := range conns {
		if c.IsDead() {
			t.Error("dead socket survived ReapDead")
		}
	}
}

// TestUDPPool_GlobalCapEvictsLRU verifies the global live-socket cap (H1):
// dialing a third key over maxTotal evicts the least-recently-used socket so
// a flood of distinct authoritative addresses cannot grow the pool without
// bound, and the new socket still serves queries.
func TestUDPPool_GlobalCapEvictsLRU(t *testing.T) {
	_, addr1 := startFakeUDPServer(t, 0)
	_, addr2 := startFakeUDPServer(t, 0)
	_, addr3 := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 2, testKeyExtractor) // maxTotal = 2

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr1, addr1, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr2, addr2, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	// Deterministic LRU order — dials all land in the same NowUnix() second.
	c1.lastUsed.Store(100)
	c2.lastUsed.Store(200)

	c3, err := p.Acquire(context.Background(), addr3, addr3, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 3: %v", err)
	}
	if c3 == nil {
		t.Fatal("acquire 3 returned nil socket")
	}

	if !c1.IsDead() {
		t.Error("LRU socket (c1) must be evicted at the global cap")
	}
	if c2.IsDead() {
		t.Error("c2 must survive — it is not the LRU")
	}

	// The evicted key is dropped from the pool entirely; total is back at cap.
	p.mu.Lock()
	total, keys := p.total, len(p.conns)
	_, key1Present := p.conns[addr1]
	p.mu.Unlock()
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}
	if keys != 2 {
		t.Errorf("keys = %d, want 2", keys)
	}
	if key1Present {
		t.Error("evicted key's empty entry must be deleted")
	}

	// The new socket is fully usable.
	if _, _, err := c3.Exchange(context.Background(), envWire([]byte("01query")), asciiKey("01")); err != nil {
		t.Fatalf("exchange on new socket: %v", err)
	}
}

// TestUDPPool_GlobalCapPrefersIdle verifies eviction skips sockets with
// queries in flight: an idle socket is evicted even when it is not the LRU.
func TestUDPPool_GlobalCapPrefersIdle(t *testing.T) {
	_, addr1 := startFakeUDPServer(t, 0)
	_, addr2 := startFakeUDPServer(t, 0)
	_, addr3 := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 2, testKeyExtractor)

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr1, addr1, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr2, addr2, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	// c1 is the LRU but has a query in flight — eviction must prefer c2.
	c1.lastUsed.Store(100)
	c2.lastUsed.Store(200)
	c1.inFlight.Add(1)

	if _, err := p.Acquire(context.Background(), addr3, addr3, false, dialFunc); err != nil {
		t.Fatalf("acquire 3: %v", err)
	}

	if !c2.IsDead() {
		t.Error("idle socket must be evicted before an in-flight one")
	}
	if c1.IsDead() {
		t.Error("in-flight socket must survive eviction")
	}
	c1.inFlight.Add(-1)
}

// TestUDPPool_GlobalCapDeadFirst verifies eviction frees pinned dead sockets
// (awaiting the periodic ReapDead sweep) before touching live ones.
func TestUDPPool_GlobalCapDeadFirst(t *testing.T) {
	_, addr1 := startFakeUDPServer(t, 0)
	_, addr2 := startFakeUDPServer(t, 0)
	_, addr3 := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 2, testKeyExtractor)

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr1, addr1, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr2, addr2, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	// Kill c1 the way readLoop does — close() only, the pool never hears.
	c1.close()

	c3, err := p.Acquire(context.Background(), addr3, addr3, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 3: %v", err)
	}
	if c3 == nil {
		t.Fatal("acquire 3 returned nil socket")
	}

	if c2.IsDead() {
		t.Error("live socket must survive when a dead one can be freed")
	}
	p.mu.Lock()
	_, key1Present := p.conns[addr1]
	total := p.total
	p.mu.Unlock()
	if key1Present {
		t.Error("dead socket must be removed from the pool")
	}
	if total != 2 {
		t.Errorf("total = %d, want 2", total)
	}
}

// TestUDPPool_GlobalCapBusyOvershoot verifies the soft-cap contract: when
// every socket in a pool at maxTotal has queries in flight, a new dial is
// NOT forced through eviction of a busy socket (which would fail its
// waiters and re-enter the dial churn loop) — the pool overshoots maxTotal
// and the new socket is served.
func TestUDPPool_GlobalCapBusyOvershoot(t *testing.T) {
	_, addr1 := startFakeUDPServer(t, 0)
	_, addr2 := startFakeUDPServer(t, 0)
	_, addr3 := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 2, testKeyExtractor) // maxTotal = 2

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	c1, err := p.Acquire(context.Background(), addr1, addr1, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	c2, err := p.Acquire(context.Background(), addr2, addr2, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 2: %v", err)
	}
	// Both sockets busy — the only way the old code made room at the cap.
	c1.inFlight.Add(1)
	c2.inFlight.Add(1)
	defer c1.inFlight.Add(-1)
	defer c2.inFlight.Add(-1)

	c3, err := p.Acquire(context.Background(), addr3, addr3, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire 3: %v", err)
	}
	if c3 == nil {
		t.Fatal("acquire 3 returned nil socket")
	}
	if c1.IsDead() || c2.IsDead() {
		t.Error("busy sockets must never be evicted at the global cap")
	}
	p.mu.Lock()
	total := p.total
	p.mu.Unlock()
	if total != 3 {
		t.Errorf("total = %d, want 3 (soft-cap overshoot)", total)
	}
}

// TestUDPPool_AcquireWantTTL verifies TTL capture is only created when the
// caller asked for it (hopguard upstreams) — spoofguard-only and plain
// upstreams dial TTL-free sockets.
func TestUDPPool_AcquireWantTTL(t *testing.T) {
	_, addr := startFakeUDPServer(t, 0)
	p := NewUDPPool(4, 16, 0, testKeyExtractor)

	dialFunc := func(ctx context.Context, a string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", a)
	}

	plain, err := p.Acquire(context.Background(), addr, addr, false, dialFunc)
	if err != nil {
		t.Fatalf("acquire (no TTL): %v", err)
	}
	if plain.Capture() != nil {
		t.Error("socket acquired without wantTTL must have no TTL capture")
	}

	hg, err := p.Acquire(context.Background(), addr+"|hg", addr, true, dialFunc)
	if err != nil {
		t.Fatalf("acquire (TTL): %v", err)
	}
	if hg.Capture() == nil {
		t.Skip("platform does not support TTL capture — nil capture is the documented degradation")
	}
}

func TestPacketBufTiers(t *testing.T) {
	tests := []struct {
		size    int
		wantCap int
	}{
		{100, packetBufSmall},
		{1000, packetBufMedium},
		{4000, packetBufLarge},
		{20000, 20000}, // beyond the largest tier — fresh alloc, no pool
	}
	for _, tt := range tests {
		packet, release := acquirePacketBuf(tt.size)
		if got := cap(packet); got != tt.wantCap {
			t.Errorf("acquire(%d): cap = %d, want %d", tt.size, got, tt.wantCap)
		}
		release()
		// Re-acquire: capacity class survives the round-trip.  No clear on
		// release — readLoop's copy always fills the consumed range [0:n]
		// and the slice length bounds every reader to n.
		packet2, release2 := acquirePacketBuf(tt.size)
		if got := cap(packet2); got != tt.wantCap {
			t.Errorf("acquire(%d) after release: cap = %d, want %d", tt.size, got, tt.wantCap)
		}
		release2()
	}
}

func TestDrainCollectChClosedChannelReturns(t *testing.T) {
	// Regression: drainCollectCh on a CLOSED channel used to spin forever —
	// a non-blocking receive on a closed channel is always ready, so the
	// default branch never fired (observed as one 100% core per dead conn,
	// hit via ExchangeCollect's write-error path and ReleaseCollect).
	ch := make(chan collectPacket, 4)
	released := 0
	for range 3 {
		ch <- collectPacket{Release: func() { released++ }}
	}
	close(ch)

	done := make(chan struct{})
	go func() {
		drainCollectCh(ch)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("drainCollectCh did not return on a closed channel")
	}
	if released != 3 {
		t.Errorf("released = %d, want 3 (buffered packets must still be released)", released)
	}
}

func TestDrainCollectChOpenChannelDrains(t *testing.T) {
	ch := make(chan collectPacket, 4)
	released := 0
	for range 3 {
		ch <- collectPacket{Release: func() { released++ }}
	}
	drainCollectCh(ch)
	if released != 3 {
		t.Errorf("released = %d, want 3", released)
	}
}

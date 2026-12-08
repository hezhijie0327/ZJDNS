// Acquire behind a saturated key: an acquire whose key has every dial slot in
// flight and nothing reusable parks until a dial finishes.

package pool

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// errDialRefused stands in for an upstream that refuses connections.
var errDialRefused = errors.New("connection refused")

// gatedDial is a dialFunc whose every call blocks until released closes, then
// dials a fake connection or fails with errDialRefused.
func gatedDial(released <-chan struct{}, fail *atomic.Bool, calls *atomic.Int32) dialFunc {
	return func(context.Context, string) (net.Conn, error) {
		calls.Add(1)
		<-released
		if fail.Load() {
			return nil, errDialRefused
		}
		client, _ := newFakeDNSConnPair()
		return client, nil
	}
}

// acquireAsync runs one ConnPool acquire in the background and reports its
// error.
func acquireAsync(p *ConnPool, key string, dial dialFunc) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := p.Acquire(context.Background(), key, key, dial)
		done <- err
	}()
	return done
}

// waitPoolState blocks until cond holds for the pool, polled under its mutex.
func waitPoolState(t *testing.T, p *ConnPool, cond func(*ConnPool) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		ok := cond(p)
		p.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the pool never reached the expected state")
}

// assertParked fails when a background acquire has already answered.
func assertParked(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("the acquire behind a saturated key answered at once: %v", err)
	default:
	}
}

// quicTestTLS is the client config for the fake QUIC server.
func quicTestTLS() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: loopback test — self-signed cert
		NextProtos:         []string{testALPN},
	}
}

// quicAcquireAsync runs one QUIC acquire in the background and reports its
// error.
func quicAcquireAsync(p *QUIC, dial quicDialFunc) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := p.Acquire(context.Background(), "k", dial)
		done <- err
	}()
	return done
}

// waitQUICState blocks until cond holds for the QUIC pool, polled under its
// mutex.
func waitQUICState(t *testing.T, p *QUIC, cond func(*QUIC) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		ok := cond(p)
		p.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the QUIC pool never reached the expected state")
}

// TestPoolAcquire_WaitsForInFlightDial pins the saturated-key behaviour: with
// every dial slot in flight and nothing reusable, an acquire parks until the
// dial finishes and then reuses the connection — the cold-start burst that
// used to fail at once with ErrNoAvailableSocket.
func TestPoolAcquire_WaitsForInFlightDial(t *testing.T) {
	p := NewConnPool(1, 16, 0)
	defer p.Shutdown()
	released := make(chan struct{})
	var fail atomic.Bool
	var calls atomic.Int32
	dial := gatedDial(released, &fail, &calls)

	dialer := acquireAsync(p, "k", dial) // takes the only dial slot
	waitPoolState(t, p, func(p *ConnPool) bool { return p.dialing["k"] == 1 })

	waiter := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.watching["k"] != nil })
	assertParked(t, waiter)

	close(released)
	if err := <-dialer; err != nil {
		t.Fatalf("dialing acquire: %v", err)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("parked acquire: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("dial ran %d times, want once — the parked acquire reuses the dialed connection", n)
	}
}

// TestPoolAcquire_SharesDialFailure pins the failure side: a failed dial
// fails the parked acquire with the dial's error.  It never re-dials in turn
// — that would serialise the waiters behind one dead upstream.
func TestPoolAcquire_SharesDialFailure(t *testing.T) {
	p := NewConnPool(1, 16, 0)
	defer p.Shutdown()
	released := make(chan struct{})
	var fail atomic.Bool
	fail.Store(true)
	var calls atomic.Int32
	dial := gatedDial(released, &fail, &calls)

	dialer := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.dialing["k"] == 1 })
	waiter := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.watching["k"] != nil })
	close(released)

	if err := <-dialer; !errors.Is(err, errDialRefused) {
		t.Fatalf("dialing acquire = %v, want the dial error", err)
	}
	if err := <-waiter; !errors.Is(err, errDialRefused) {
		t.Fatalf("parked acquire = %v, want the dial's error", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("dial ran %d times, want once — a parked acquire must not re-dial", n)
	}
}

// TestPoolAcquire_SiblingDialWins pins the sibling rule: a failed dial does
// not fail the parked acquire while another dial for the key is still in
// flight — the sibling's connection serves it.
func TestPoolAcquire_SiblingDialWins(t *testing.T) {
	p := NewConnPool(2, 16, 0)
	defer p.Shutdown()
	var calls atomic.Int32
	firstDial, secondDial := make(chan struct{}), make(chan struct{})
	dial := func(context.Context, string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			<-firstDial
			return nil, errDialRefused
		}
		<-secondDial
		client, _ := newFakeDNSConnPair()
		return client, nil
	}

	a := acquireAsync(p, "k", dial)
	b := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.dialing["k"] == 2 })
	waiter := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.watching["k"] != nil })

	close(firstDial) // the first dial fails while the second is still in flight
	assertParked(t, waiter)
	close(secondDial)

	// Which caller owns the failing dial is a scheduling detail: one of the
	// two dialing acquires fails, the other lands its connection.
	failed, landed := <-a, <-b
	if failed == nil && landed != nil {
		failed, landed = landed, failed
	}
	if !errors.Is(failed, errDialRefused) || landed != nil {
		t.Fatalf("dialing acquires = %v, %v; want one dial error and one connection", failed, landed)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("parked acquire behind a failed sibling dial: %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("dial ran %d times, want twice — the parked acquire used the sibling's connection", n)
	}
}

// TestPoolAcquire_WaitShutdownFailsFast pins the fail-fast contract for a
// parked acquire: shutting the pool down wakes it with ErrPoolShutdown.
func TestPoolAcquire_WaitShutdownFailsFast(t *testing.T) {
	p := NewConnPool(1, 16, 0)
	released := make(chan struct{})
	var fail atomic.Bool
	var calls atomic.Int32
	dial := gatedDial(released, &fail, &calls)

	dialer := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.dialing["k"] == 1 })
	waiter := acquireAsync(p, "k", dial)
	waitPoolState(t, p, func(p *ConnPool) bool { return p.watching["k"] != nil })

	p.Shutdown()
	select {
	case err := <-waiter:
		if !errors.Is(err, ErrPoolShutdown) {
			t.Fatalf("parked acquire after Shutdown = %v, want ErrPoolShutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not wake the parked acquire")
	}

	// The dial still in flight is discarded on arrival — a shut-down pool
	// admits nothing.
	close(released)
	if err := <-dialer; !errors.Is(err, ErrPoolShutdown) {
		t.Fatalf("dialing acquire after Shutdown = %v, want ErrPoolShutdown", err)
	}
}

// TestQUICAcquire_WaitsForInFlightDial pins the ConnPool contract on the QUIC
// pool against a real loopback QUIC pair: a parked acquire reuses the
// connection of the dial it waited for and never dials a second time.
func TestQUICAcquire_WaitsForInFlightDial(t *testing.T) {
	addr := startFakeQUICServer(t)
	released := make(chan struct{})
	var calls atomic.Int32
	clientTLS := quicTestTLS()
	dial := func(ctx context.Context, _ string) (*quic.Conn, error) {
		calls.Add(1)
		<-released
		return quic.DialAddr(ctx, addr, clientTLS, nil)
	}
	p := NewQUIC(1, 0)
	defer p.Shutdown()

	dialer := quicAcquireAsync(p, dial)
	waitQUICState(t, p, func(p *QUIC) bool { return p.dialing["k"] == 1 })
	waiter := quicAcquireAsync(p, dial)
	waitQUICState(t, p, func(p *QUIC) bool { return p.watching["k"] != nil })
	assertParked(t, waiter)

	close(released)
	if err := <-dialer; err != nil {
		t.Fatalf("dialing acquire: %v", err)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("parked acquire: %v", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("dial ran %d times, want once — the parked acquire reuses the dialed connection", n)
	}
}

// TestQUICPut_WakesParkedAcquire pins the other wake-up path: a connection
// pooled by Put answers an acquire parked behind a pending dial.
func TestQUICPut_WakesParkedAcquire(t *testing.T) {
	addr := startFakeQUICServer(t)
	p := NewQUIC(1, 0)
	never := make(chan struct{})
	defer close(never) // lets the pending dial fail once the test is over
	defer p.Shutdown()
	var calls atomic.Int32
	pending := func(context.Context, string) (*quic.Conn, error) {
		calls.Add(1)
		<-never
		return nil, errDialRefused
	}

	quicAcquireAsync(p, pending) // holds the only dial slot until cleanup
	waitQUICState(t, p, func(p *QUIC) bool { return p.dialing["k"] == 1 })
	waiter := quicAcquireAsync(p, pending)
	waitQUICState(t, p, func(p *QUIC) bool { return p.watching["k"] != nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, quicTestTLS(), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	p.Put("k", conn)

	select {
	case err := <-waiter:
		if err != nil {
			t.Fatalf("parked acquire after Put: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Put did not wake the parked acquire")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("dial ran %d times, want once", n)
	}
}

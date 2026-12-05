package pool

import (
	"context"
	"net"
	"testing"
)

// TestPoolAcquire_WarmZeroAlloc pins the warm Acquire path of every pool at
// zero allocations.  The core takes its connection wrapper as a plain func
// value — a per-call closure would put one allocation on every upstream
// query.  The sample averages over 100 acquires so a stray allocation on an
// unrelated goroutine (a read loop winding down) cannot fail the run; a real
// regression costs at least one allocation per acquire.
func TestPoolAcquire_WarmZeroAlloc(t *testing.T) {
	const key = "zero"
	ctx := context.Background()

	t.Run("tcp", func(t *testing.T) {
		dial := fakeDialer()
		p := NewConnPool(4, 16, 0)
		defer p.Shutdown()

		if _, err := p.Acquire(ctx, key, key, dial); err != nil {
			t.Fatalf("warm acquire: %v", err)
		}
		assertWarmAcquireZeroAlloc(t, func() error {
			_, err := p.Acquire(ctx, key, key, dial)
			return err
		})
	})

	t.Run("udp", func(t *testing.T) {
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer func() { _ = listener.Close() }()

		dial := udpDialer(listener.LocalAddr().String())
		p := NewUDPPool(4, 16, 0, testKeyExtractor)
		defer p.Shutdown()

		if _, err := p.Acquire(ctx, key, key, false, dial); err != nil {
			t.Fatalf("warm acquire: %v", err)
		}
		assertWarmAcquireZeroAlloc(t, func() error {
			_, err := p.Acquire(ctx, key, key, false, dial)
			return err
		})
	})

	t.Run("raw", func(t *testing.T) {
		dial := fakeDialer()
		p := NewRawPool(4, 16, 0, rawTestExtractor)
		defer p.Shutdown()

		if _, err := p.Acquire(ctx, key, key, dial); err != nil {
			t.Fatalf("warm acquire: %v", err)
		}
		assertWarmAcquireZeroAlloc(t, func() error {
			_, err := p.Acquire(ctx, key, key, dial)
			return err
		})
	})
}

// assertWarmAcquireZeroAlloc fails when a warm acquire allocates, on average,
// once or more per call.
func assertWarmAcquireZeroAlloc(t *testing.T, acquire func() error) {
	t.Helper()
	allocs := testing.AllocsPerRun(100, func() {
		if err := acquire(); err != nil {
			t.Fatalf("acquire: %v", err)
		}
	})
	if allocs >= 1 {
		t.Fatalf("warm Acquire allocates %.2f objects/call, want < 1", allocs)
	}
}

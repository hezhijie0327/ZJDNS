package server

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"
)

// TestRunBackgroundTickerSurvivesPanic pins the R1 P1 fix: the panic
// recover sits INSIDE the tick loop, so a panicking tick cannot permanently
// kill a periodic task (cookie rotation, state compaction, pool reaping,
// oDoH key rotation) — the next tick must still run.
func TestRunBackgroundTickerSurvivesPanic(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{}
	s.backgroundGroup, s.backgroundCtx = errgroup.WithContext(parent)

	ticks := make(chan int, 4)
	var tick int
	started := make(chan struct{})
	s.runBackgroundTicker("panic test", 10*time.Millisecond, func() {
		if tick == 0 {
			close(started)
			tick++
			panic("first tick panics")
		}
		tick++
		ticks <- tick
	})

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("first tick never ran")
	}
	select {
	case n := <-ticks:
		if n != 2 {
			t.Fatalf("second tick count = %d, want 2", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the next tick never ran after the panicking one — task was killed")
	}

	cancel()
	_ = s.backgroundGroup.Wait()
}

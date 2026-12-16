package latency

import (
	"context"
	"errors"
	"math"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
	"zjdns/config"
)

func TestNew_NilContext(t *testing.T) {
	p := New([]config.LatencyProbeStep{{Protocol: "tcp", Timeout: 50}}, nil)
	if p == nil {
		t.Fatal("New should return non-nil Prober even with nil context")
	}
	if p.ctx == nil {
		t.Fatal("Prober should have non-nil background context")
	}
}

func TestNew_EmptySteps(t *testing.T) {
	p := New(nil, context.Background())
	if p == nil {
		t.Fatal("New should return non-nil Prober")
	}
}

func TestProbeIPsLatency_NilProber(t *testing.T) {
	var p *Prober
	ips := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}
	result, _ := p.ProbeIPsLatency(context.Background(), ips)
	if len(result) != len(ips) {
		t.Fatalf("nil Prober should return input as-is, got %d", len(result))
	}
}

func TestProbeIPsLatency_Empty(t *testing.T) {
	p := New([]config.LatencyProbeStep{{Protocol: "tcp", Timeout: 50}}, context.Background())
	result, _ := p.ProbeIPsLatency(context.Background(), nil)
	if result != nil {
		t.Error("ProbeIPsLatency with nil input should return nil")
	}
}

func TestProbeIPsLatency_Single(t *testing.T) {
	p := New([]config.LatencyProbeStep{{Protocol: "tcp", Timeout: 50}}, context.Background())
	ips := []net.IP{net.ParseIP("1.1.1.1")}
	result, _ := p.ProbeIPsLatency(context.Background(), ips)
	if len(result) != 1 {
		t.Fatalf("single IP should be returned, got %d", len(result))
	}
	if !result[0].Equal(ips[0]) {
		t.Error("single IP should be unchanged")
	}
}

func TestProbeIPsLatency_NoSteps(t *testing.T) {
	p := New(nil, context.Background())
	ips := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}
	result, _ := p.ProbeIPsLatency(context.Background(), ips)
	if len(result) != 2 {
		t.Fatalf("no steps should return input as-is, got %d", len(result))
	}
}

func TestProbeIPsLatency_LoopbackPrivate(t *testing.T) {
	p := New([]config.LatencyProbeStep{{Protocol: "tcp", Timeout: 50}}, context.Background())
	ips := []net.IP{
		net.ParseIP("127.0.0.1"),
		net.ParseIP("192.168.1.1"),
		net.ParseIP("10.0.0.1"),
		net.ParseIP("::1"),
	}
	result, _ := p.ProbeIPsLatency(context.Background(), ips)
	if len(result) != 4 {
		t.Fatalf("loopback/private IPs should be returned as-is, got %d", len(result))
	}
	// Loopback and private IPs should get MaxInt64 latency and sort to end.
	// Since all are unprobeable, order should be unchanged.
}

func TestProbeIPsLatency_ConcurrentCalls(t *testing.T) {
	// Regression: concurrent ProbeIPsLatency calls (one per probe key) on a
	// shared Prober used to panic with "WaitGroup is reused before previous
	// Wait has returned" — the shared WaitGroup's Wait overlapped another
	// call's Add. Waits are now per-call; the shared group is lifecycle-only.
	p := New([]config.LatencyProbeStep{{Protocol: "ping", Timeout: 50}}, context.Background())
	defer p.Close()
	ips := []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}

	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			_, _ = p.ProbeIPsLatency(context.Background(), ips)
		})
	}
	wg.Wait()
}

func TestProbeIPsLatency_TimeoutNoLeak(t *testing.T) {
	// Every probe times out (unreachable TEST-NET IP, 10ms step timeout).
	// Goroutines and heap objects must return to baseline — verifies the
	// timeout paths release sockets, contexts, and workers.
	p := New([]config.LatencyProbeStep{{Protocol: "tcp", Port: 443, Timeout: 10}}, context.Background())
	defer p.Close()
	unreachable := []net.IP{net.ParseIP("192.0.2.1")}

	runtime.GC()
	var m0 runtime.MemStats
	runtime.ReadMemStats(&m0)
	g0 := runtime.NumGoroutine()

	for range 300 {
		_, _ = p.ProbeIPsLatency(context.Background(), unreachable)
	}
	time.Sleep(200 * time.Millisecond) // workers exit
	runtime.GC()
	var m1 runtime.MemStats
	runtime.ReadMemStats(&m1)
	g1 := runtime.NumGoroutine()

	if g1 > g0+5 {
		t.Errorf("goroutine leak: %d → %d", g0, g1)
	}
	if m1.HeapObjects > m0.HeapObjects+5000 {
		t.Errorf("heap object leak: %d → %d", m0.HeapObjects, m1.HeapObjects)
	}
}

// TestMeasureSteps_FailedStepPenalty pins the rank metric: the estimate is
// the successful step's own duration plus a bounded penalty per failed step
// — never the accumulated wall clock of failed steps (an ICMP timeout must
// not swamp a fast TCP success when ranking).
func TestMeasureSteps_FailedStepPenalty(t *testing.T) {
	steps := []config.LatencyProbeStep{
		{Protocol: "ping", Timeout: 5000},
		{Protocol: "tcp", Timeout: 100},
	}

	t.Run("first step succeeds — no penalty", func(t *testing.T) {
		d := measureSteps(steps, func(_ config.LatencyProbeStep, timeout time.Duration) error {
			if timeout != 5000*time.Millisecond {
				t.Errorf("step timeout = %v, want 5s", timeout)
			}
			return nil
		})
		if d > 100*time.Millisecond {
			t.Errorf("latency = %v, want ~0 (success on step 1, no penalty)", d)
		}
	})

	t.Run("failed first step — bounded penalty added", func(t *testing.T) {
		calls := 0
		d := measureSteps(steps, func(_ config.LatencyProbeStep, timeout time.Duration) error {
			calls++
			if calls == 1 {
				return errors.New("blocked")
			}
			if timeout != 100*time.Millisecond {
				t.Errorf("step 2 timeout = %v, want 100ms (configured, not default)", timeout)
			}
			return nil
		})
		if d > config.DefaultLatencyProbeFailedStepPenalty+100*time.Millisecond {
			t.Errorf("latency = %v, want <= penalty + step 2 duration (got the step 1 timeout charged?)", d)
		}
		if d < config.DefaultLatencyProbeFailedStepPenalty {
			t.Errorf("latency = %v, want >= one failed-step penalty", d)
		}
	})

	t.Run("all steps fail — unprobed", func(t *testing.T) {
		d := measureSteps(steps, func(_ config.LatencyProbeStep, _ time.Duration) error {
			return errors.New("blocked")
		})
		if d != time.Duration(math.MaxInt64) {
			t.Errorf("latency = %v, want MaxInt64", d)
		}
	})
}

func TestProbeIPLatency_LoopbackPrivate(t *testing.T) {
	p := New([]config.LatencyProbeStep{{Protocol: config.ProtoTCP, Port: 9, Timeout: 50}}, context.Background())
	defer p.Close()

	if _, ok := p.ProbeIPLatency(context.Background(), net.ParseIP("127.0.0.1")); ok {
		t.Fatal("loopback must not be probed")
	}
	if _, ok := p.ProbeIPLatency(context.Background(), net.ParseIP("192.0.2.1")); ok {
		t.Fatal("private address must not be probed")
	}
}

func TestProbeIPLatency_NoSteps(t *testing.T) {
	p := New(nil, context.Background())
	defer p.Close()

	if _, ok := p.ProbeIPLatency(context.Background(), net.ParseIP("203.0.113.1")); ok {
		t.Fatal("no probe steps must report failure")
	}
}

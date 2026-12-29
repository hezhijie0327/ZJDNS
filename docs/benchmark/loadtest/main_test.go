package main

import (
	"context"
	"testing"
	"zjdns/config"
)

// TestQueryOnceRecoversPanic: the panic guard wraps the iteration body —
// a panicked exchange must come back as (false, no-latency, error), never
// propagate and retire the worker lane.  The latency is negative so the
// worker skips the accounting: a zero would poison the run's minimum and
// deflate its average.
func TestQueryOnceRecoversPanic(t *testing.T) {
	// A nil *Stack panics inside ExecuteQuery — the recovery turns it into
	// a failed iteration.
	ok, latUs, qerr := queryOnce(context.Background(), nil, &config.UpstreamServer{Address: "127.0.0.1:1", Protocol: "udp"}, "www.bench.test.")
	if ok {
		t.Fatalf("queryOnce succeeded on a nil stack")
	}
	if latUs >= 0 {
		t.Fatalf("panicked iteration reported latency %d — the worker would account it into min/avg", latUs)
	}
	if qerr == nil {
		t.Fatalf("queryOnce reported no error for the panicked iteration")
	}
}

// TestQueryOnceSurvivesRepeatedPanics pins the §5 shape: N panicking
// iterations in a row all execute — the guard is per task, not per lane.
func TestQueryOnceSurvivesRepeatedPanics(t *testing.T) {
	server := &config.UpstreamServer{Address: "127.0.0.1:1", Protocol: "udp"}
	for range 8 {
		if ok, _, _ := queryOnce(context.Background(), nil, server, "www.bench.test."); ok {
			t.Fatalf("queryOnce succeeded on a nil stack")
		}
	}
}

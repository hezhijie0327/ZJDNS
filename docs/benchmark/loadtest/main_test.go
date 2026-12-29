package main

import (
	"context"
	"testing"
	"zjdns/config"
)

// TestQueryOnceRecoversPanic: the panic guard wraps the iteration body —
// a panicked exchange must come back as (false, latency, error), never
// propagate and retire the worker lane.
func TestQueryOnceRecoversPanic(t *testing.T) {
	// A nil *Stack panics inside ExecuteQuery — the recovery turns it into
	// a failed iteration.
	ok, _, qerr := queryOnce(context.Background(), nil, &config.UpstreamServer{Address: "127.0.0.1:1", Protocol: "udp"}, "www.bench.test.")
	if ok {
		t.Fatalf("queryOnce succeeded on a nil stack")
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

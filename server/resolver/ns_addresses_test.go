package resolver

import (
	"testing"
	"zjdns/cache"
	"zjdns/config"
)

// TestSortAddrsByLatency pins the ranking source: addresses order by the
// cache's smoothed probe LATENCY (fastest first, unprobed last).  Sorting by
// LatencyLastProbe instead — the probe TIMESTAMP — was the pre-fix bug: the
// walk ranked root/NS addresses by probe recency, never by latency.
func TestSortAddrsByLatency(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	store.UpdateLatencyBatch(map[string]int{
		"192.0.2.10": 5,   // fast
		"192.0.2.20": 200, // slow
		"192.0.2.30": 100, // mid
		// 192.0.2.40 never probed
	})
	r := &Recursive{cache: store}

	got := r.sortAddrsByLatency([]string{
		"192.0.2.20:53", // slow — must not lead
		"192.0.2.40:53", // unprobed — must trail
		"192.0.2.10:53", // fast — must lead
		"192.0.2.30:53", // mid
	})

	want := []string{"192.0.2.10:53", "192.0.2.30:53", "192.0.2.20:53", "192.0.2.40:53"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted[%d] = %s, want %s (full order %v)", i, got[i], want[i], got)
		}
	}
}

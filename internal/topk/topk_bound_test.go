package topk

import (
	"strconv"
	"testing"
)

// TestNonStringKeysKeepFullCapacity pins the bound for a key type the map
// cannot hash to a shard: a single shard holds the whole budget — sharded
// by mistake, every key landed on shard 0 and the map retained
// capacity/shardCount+1 entries.
func TestNonStringKeysKeepFullCapacity(t *testing.T) {
	const capacity = 160
	m := New[int](capacity)
	for i := range 4 * capacity {
		m.Inc(i)
	}
	if got := m.Len(); got > capacity {
		t.Fatalf("Len = %d, want at most %d", got, capacity)
	}
	if got := len(m.TopN(capacity)); got != capacity {
		t.Fatalf("TopN = %d entries, want the full %d", got, capacity)
	}
}

// TestOverflowEvictsALowestCountBatch pins the amortized overflow: one scan
// removes capacity/evictBatchDivisor entries of the lowest count, so a
// flood of one-off keys pays one O(N) scan per batch, not per key.
func TestOverflowEvictsALowestCountBatch(t *testing.T) {
	const capacity = 160
	m := New[int](capacity)
	for i := range capacity {
		m.Inc(i)
	}
	m.Inc(-1) // newcomer on a full shard of count-1 entries
	want := capacity - capacity/evictBatchDivisor + 1
	if got := m.Len(); got != want {
		t.Fatalf("Len after one newcomer = %d, want %d (a batch of %d evicted)", got, want, capacity/evictBatchDivisor)
	}

	// A hot key survives: the batch only takes the lowest count.
	m.Clear()
	for i := range capacity {
		m.Inc(i)
	}
	for range 50 {
		m.Inc(7)
	}
	m.Inc(-1)
	if entries := m.TopN(1); len(entries) != 1 || entries[0].Key != 7 || entries[0].Count != 51 {
		t.Fatalf("top entry after overflow = %v, want key 7 at count 51", entries)
	}
}

// TestDistinctCountsEvictOnePerScan pins the worst case the package doc
// states: when every count differs, a batch is a single entry.
func TestDistinctCountsEvictOnePerScan(t *testing.T) {
	const capacity = 64
	m := New[int](capacity)
	for i := range capacity {
		for range i + 1 {
			m.Inc(i)
		}
	}
	m.Inc(-1)
	if got := m.Len(); got != capacity {
		t.Fatalf("Len = %d, want %d (exactly the minimum evicted)", got, capacity)
	}
	if entries := m.TopN(capacity); entries[len(entries)-1].Key == 0 {
		t.Fatalf("the count-1 entry %s survived", strconv.Itoa(0))
	}
}

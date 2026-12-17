package topk

import "testing"

// keys feeds the diverse-traffic control: 1024 distinct names that spread
// across all shards.
var keys = func() [1024]string {
	var a [1024]string
	for i := range a {
		a[i] = "key" + string(rune('a'+i%26)) + ".example.org."
	}
	return a
}()

// BenchmarkTopkHotKeyIncParallel pins the hot-key shape the pprof audit
// found: one popular domain collapses every Inc onto a single shard, so
// the increment must run on the entry's own atomic — never inside a
// critical section.
func BenchmarkTopkHotKeyIncParallel(b *testing.B) {
	m := New[string](1000)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			m.Inc("hot.example.org.")
		}
	})
}

// BenchmarkTopkDiverseIncParallel is the diverse-traffic control: keys
// spread across all shards.
func BenchmarkTopkDiverseIncParallel(b *testing.B) {
	m := New[string](10000)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := uint64(0) // per-worker: the key index is a spread mechanism, not shared state
		for pb.Next() {
			i++
			m.Inc(keys[i&1023])
		}
	})
}

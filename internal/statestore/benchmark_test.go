package statestore

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"
)

// Same shape as spillfile's BenchmarkGetSorted (1000 records merged into
// sorted blocks): the delta to the native numbers is the per-call namespace
// prefix concat — one small string allocation on top of spillfile.Get's own
// []byte(key) conversion.
func BenchmarkNamespaceGetHit(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "bench.bin"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close(context.Background()) }()
	ns, err := st.Namespace("cache")
	if err != nil {
		b.Fatal(err)
	}
	wire := bytes.Repeat([]byte{0xAA}, 400)
	for i := range 1000 {
		key := fmt.Sprintf("key-%04d.example.", i)
		if err := ns.Put(key, int64(i), 300, true, wire); err != nil {
			b.Fatal(err)
		}
	}
	if err := st.Compact(func(string, string, int64, int) bool { return true }); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		key := fmt.Sprintf("key-%04d.example.", i%1000)
		if _, _, _, _, ok := ns.Get(key); !ok {
			b.Fatal("miss")
		}
	}
}

// Same shape as spillfile's BenchmarkPut: repeated Put of one fixed key —
// the delta to the native number is the per-call prefix concat.
func BenchmarkNamespacePut(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "bench.bin"))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close(context.Background()) }()
	ns, err := st.Namespace("cache")
	if err != nil {
		b.Fatal(err)
	}
	wire := bytes.Repeat([]byte{0xAA}, 400)
	b.ResetTimer()
	for i := 0; b.Loop(); i++ {
		if err := ns.Put("example.com.\x001\x001\x00\x0016", int64(i), 300, true, wire); err != nil {
			b.Fatal(err)
		}
	}
}

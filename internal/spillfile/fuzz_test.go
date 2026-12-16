package spillfile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// FuzzOpen treats arbitrary bytes as a state file: Open must either refuse
// them with an error or hand back a store whose every operation stays
// memory-bounded and panic-free — the header's block count used to size an
// allocation from untrusted bytes before it was bounded by the file size.
func FuzzOpen(f *testing.F) {
	seedPath := filepath.Join(f.TempDir(), "seed")
	st, err := Create(seedPath)
	if err != nil {
		f.Fatal(err)
	}
	if err := st.Put("one.example.", 1, 300, false, []byte("wire")); err != nil {
		f.Fatal(err)
	}
	if err := st.Compact(func(string, int64, int) bool { return true }); err != nil {
		f.Fatal(err)
	}
	if err := st.Close(); err != nil {
		f.Fatal(err)
	}
	valid, err := os.ReadFile(seedPath) //nolint:gosec // G304: the seed file this test just wrote
	if err != nil {
		f.Fatal(err)
	}
	inflated := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(inflated[len(Magic)+1+8:], 0x7fffffff)

	f.Add(valid)
	f.Add(inflated)
	f.Add(valid[:len(valid)/2])
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "spill.bin")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := Open(path)
		if err != nil {
			return
		}
		defer func() { _ = st.Close() }()
		st.Entries()
		st.Get("one.example.")
		_ = st.Put("x", 1, 300, false, []byte("w"))
		_ = st.Compact(func(string, int64, int) bool { return true })
		st.Entries()
	})
}

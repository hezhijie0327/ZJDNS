package spillfile

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// putOne creates a store at path holding one record and closes it.
func putOne(t *testing.T, path string) {
	t.Helper()
	st, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put("one.example.", 1, 300, false, []byte("wire")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestOpen_BlockCountBounded pins the header guard: the block count sizes
// the index allocation, so it is bounded by what the sorted region can
// hold — unbounded, a tampered header made Open allocate 40 B per claimed
// block up front, up to an out-of-memory kill.
func TestOpen_BlockCountBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spill.bin")
	putOne(t, path)

	f, err := os.OpenFile(path, os.O_RDWR, 0) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	var count [4]byte
	binary.BigEndian.PutUint32(count[:], 1<<20) // a million blocks in a one-record file
	if _, err := f.WriteAt(count[:], int64(len(Magic)+1+8)); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if st != nil {
		_ = st.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "corrupt header fields") {
		t.Fatalf("Open with an inflated block count: err = %v, want the corrupt-header rejection", err)
	}
}

// TestSwapFile_ReopenFailurePoisons pins the post-rename failure path: when
// the compacted file cannot be reopened, the handle still held (the
// renamed-away inode) is closed so appends fail loudly instead of vanishing
// at restart, and compaction is refused — run against the closed handle it
// would rewrite the file empty.
func TestSwapFile_ReopenFailurePoisons(t *testing.T) {
	dir := t.TempDir()
	live, err := os.Create(filepath.Join(dir, "old")) //nolint:gosec // G304: test temp file
	if err != nil {
		t.Fatal(err)
	}
	// The reopen targets a path whose directory does not exist.
	s := &Store{path: filepath.Join(dir, "missing", "spill.bin")}
	if _, err := s.swapFile(nil, int64(headerLen), &fileRef{f: live}); err == nil {
		t.Fatal("swapFile must surface the reopen failure")
	}
	if !s.closed.Load() {
		t.Error("the store must be marked closed after a failed reopen")
	}
	if _, err := live.WriteAt([]byte("x"), 0); !errors.Is(err, os.ErrClosed) {
		t.Errorf("a write to the old handle = %v, want os.ErrClosed (appends must not vanish)", err)
	}
	if err := s.Compact(func(string, int64, int) bool { return true }); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Compact on the poisoned store = %v, want os.ErrClosed", err)
	}
}

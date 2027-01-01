package spillfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestCompactRefusesStoreAfterFailedReopen pins the double-failure path:
// when both renames fail (the Windows shape — the original file cannot be
// replaced while a handle is open) AND the reopen of the original fails,
// the only handle left is the CLOSED oldRef.  The store must refuse further
// compaction exactly as swapFile's failure path does — a Compact run
// against the closed handle would rewrite the file empty.
func TestCompactRefusesStoreAfterFailedReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.bin")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Put("k1", 100, 60, true, []byte("v1")); err != nil {
		t.Fatalf("put: %v", err)
	}

	injectRename := errors.New("injected rename failure")
	injectReopen := errors.New("injected reopen failure")
	savedRename, savedOpen := renameFile, openStoreFile
	renameFile = func(string, string) error { return injectRename }
	openStoreFile = func(string, int, os.FileMode) (*os.File, error) { return nil, injectReopen }
	defer func() { renameFile, openStoreFile = savedRename, savedOpen }()

	if err := st.Compact(func(string, int64, int) bool { return true }); !errors.Is(err, injectRename) {
		t.Fatalf("compact error = %v, want the injected rename failure", err)
	}
	if !st.closed.Load() {
		t.Fatal("store stayed open after the reopen failure — the fref points at a CLOSED handle and the next Compact would rewrite the file empty")
	}
	if err := st.Compact(func(string, int64, int) bool { return true }); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("follow-up compact error = %v, want os.ErrClosed", err)
	}
}

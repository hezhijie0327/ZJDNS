package spillfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The unified state file carries the DNSCrypt signing identity and the
// trust-anchor store (server/state_store.go dnscrypt/trustanchor namespaces)
// — creation and every rewrite path must keep it owner-only.

func requireUnixPerm(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("permission bits are not meaningful on Windows (every regular file reports 0666)")
	}
}

func TestOpenCreatesOwnerOnlyFile(t *testing.T) {
	requireUnixPerm(t)
	path := filepath.Join(t.TempDir(), "state.bin")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("state file created with mode %v, want owner-only 0600", got)
	}
}

func TestCompactPreservesOwnerOnlyMode(t *testing.T) {
	requireUnixPerm(t)
	path := filepath.Join(t.TempDir(), "state.bin")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Put("k1", 100, 60, true, []byte("v1")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := st.Compact(func(string, int64, int) bool { return true }); err != nil {
		t.Fatalf("compact: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("compacted state file mode %v, want owner-only 0600", got)
	}
}

func TestOpenWarnsOnGroupReadableFile(t *testing.T) {
	requireUnixPerm(t)
	path := filepath.Join(t.TempDir(), "state.bin")
	// A pre-existing wide-open file (an upgrade from the 0644 era) must be
	// flagged at open — the mode repair itself is the operator's call.
	//nolint:gosec // G306: seeds the insecure mode the test flags
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	// The warn path is exercised; mode is left to the operator.  Assert the
	// file was accepted so the check cannot regress into a rejection.
	if st == nil {
		t.Fatal("open returned nil store")
	}
}

func TestCompactChmodsStaleTmp(t *testing.T) {
	requireUnixPerm(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state.bin")
	// A 0644 .tmp left by a crashed pre-fix run: O_CREATE|O_TRUNC keeps the
	// old mode, so without the chmod the rename would widen the state file.
	stale := path + ".tmp"
	//nolint:gosec // G306: seeds the stale wide mode the test pins against
	if err := os.WriteFile(stale, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Put("k1", 100, 60, true, []byte("v1")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := st.Compact(func(string, int64, int) bool { return true }); err != nil {
		t.Fatalf("compact: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("compacted-over state file mode %v, want owner-only 0600 (stale .tmp mode must not resurrect)", got)
	}
}

package dnsutil

import (
	"os"
	"path/filepath"
	"testing"
)

// TestResolveDataFileFailsClosedOnStatError pins the stat-failure gate: a
// file whose permission state cannot be read (EACCES on the parent
// directory) must fail closed — the writability check skipped would load
// trust material of unknowable tamper-resistance.
func TestResolveDataFileFailsClosedOnStatError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can stat through any permission mask")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o750); err != nil { //nolint:gosec // G301: TempDir requires the dir writable for its own cleanup restore
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "root.hints"), []byte(". 3600 NS a.root-servers.net"), 0o640); err != nil { //nolint:gosec // G306: fixture content only, not trust material
		t.Fatal(err)
	}
	// Drop the directory's execute bit: stat() on the file now fails with
	// EACCES — the permission state is unknowable.
	if err := os.Chmod(sub, 0o600); err != nil {
		t.Fatal(err)
	}
	// Restore the execute bit before TempDir's cleanup tries to remove it.
	defer func() { _ = os.Chmod(sub, 0o700) }() //nolint:gosec // G302: restoring the test fixture dir for TempDir cleanup
	SetRootFilesDir(sub)
	t.Cleanup(func() { SetRootFilesDir("") })
	if got := ResolveDataFile("root.hints", "https://invalid.invalid/hints"); got != "" {
		t.Fatalf("stat-unknowable trust file returned as loadable: %s", got)
	}
}

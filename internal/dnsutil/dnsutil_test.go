package dnsutil

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"zjdns/internal/log"
)

type testCloser struct{ err error }

func TestIsValidFilePath(t *testing.T) {
	// Test with the test file itself
	if !IsValidFilePath("/etc/hosts") {
		t.Log("/etc/hosts not valid (may not exist on this system)")
	}
	// Symlinks and paths with .. should be rejected
	if IsValidFilePath("../outside") {
		t.Error("paths with .. should be rejected")
	}
	if IsValidFilePath("/proc/self/cmdline") {
		t.Error("paths under /proc should be rejected")
	}
}

func TestCloseWithLog_Nil(t *testing.T) {
	// Must not panic with nil input
	CloseWithLog(nil, "test-closer", "TEST")
}

func (c *testCloser) Close() error { return c.err }

func TestCloseWithLog_Success(t *testing.T) {
	c := &testCloser{err: nil}
	CloseWithLog(c, "test-closer", "TEST")
}

func TestCloseWithLog_Error(t *testing.T) {
	c := &testCloser{err: os.ErrNotExist}
	CloseWithLog(c, "test-closer", "TEST")
}

// TestCloseWithLog_AlreadyClosedIsSilent pins the shutdown-sweep contract: a
// resource another closer already closed — http.Server.Shutdown closes its
// listeners before the sweep reaches them — is the intended end state, not a
// warning, whether the error is the bare sentinel or wrapped by a library.
func TestCloseWithLog_AlreadyClosedIsSilent(t *testing.T) {
	var buf bytes.Buffer
	logger := log.NewLogger()
	logger.SetOutput(&buf)
	prev := log.Default
	log.Default = logger
	t.Cleanup(func() { log.Default = prev })

	for _, err := range []error{net.ErrClosed, fmt.Errorf("dtlcp: failed to send closeNotify alert: %w", net.ErrClosed)} {
		CloseWithLog(&testCloser{err: err}, "test-closer", "TEST")
	}
	if buf.Len() != 0 {
		t.Fatalf("an already-closed resource was logged: %q", buf.String())
	}

	CloseWithLog(&testCloser{err: os.ErrNotExist}, "test-closer", "TEST")
	if !strings.Contains(buf.String(), "close test-closer failed") {
		t.Fatal("a genuine close failure must still be logged")
	}
}

// CloseWithLog now accepts io.Closer at compile time, so non-closable types
// are rejected by the type system — no longer a runtime concern.

func TestHandlePanic_Recovers(t *testing.T) {
	func() {
		defer HandlePanic("test-panic-recovery")
		panic("intentional test panic")
	}()
	// If we reach here, HandlePanic successfully recovered
}

func TestIsValidFilePath_NonExistent(t *testing.T) {
	if IsValidFilePath("/nonexistent/path/12345/file.txt") {
		t.Error("non-existent file should be invalid")
	}
}

// TestIsValidFilePath_DangerousRoots pins the platform deny-list on every
// platform: a system tree's own directory is rejected like a file inside it
// (the POSIX-only prefix list was vacuous against C:\... paths and let the
// bare "/etc" through).
func TestIsValidFilePath_DangerousRoots(t *testing.T) {
	checked := 0
	for _, root := range dangerousRoots {
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			continue // not present on this machine
		}
		checked++
		if IsValidFilePath(root) {
			t.Errorf("%s: the dangerous directory itself must be rejected", root)
		}
	}
	if checked == 0 {
		t.Skip("no dangerous root exists on this machine")
	}
}

// TestIsUnderDir pins the directory-containment rule the deny-list uses: a
// sibling sharing the prefix is outside the tree.
func TestIsUnderDir(t *testing.T) {
	parent := t.TempDir()
	base := filepath.Join(parent, "tree")
	if err := os.MkdirAll(filepath.Join(base, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		base:                                true,
		filepath.Join(base, "sub", "f.txt"): true,
		filepath.Join(base, "..", "tree"):   true, // cleaned back inside
		filepath.Join(base, "..", "other"):  false,
		base + "-misc":                      false,
	} {
		if got := isUnderDir(filepath.Clean(path), base); got != want {
			t.Errorf("isUnderDir(%q, %q) = %t, want %t", path, base, got, want)
		}
	}
}

func TestIsValidFilePath_Symlink(t *testing.T) {
	// /tmp could be a symlink on macOS
	_ = IsValidFilePath("/tmp")
}

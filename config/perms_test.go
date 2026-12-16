package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"zjdns/internal/log"
)

// TestWarnInsecurePerm pins the permission warning: never on Windows (every
// regular file reports 0666 there), and elsewhere only for a group/other
// readable file, naming the file and the fix.
func TestWarnInsecurePerm(t *testing.T) {
	var buf bytes.Buffer
	log.Default.SetOutput(&buf)
	t.Cleanup(func() { log.Default.SetOutput(os.Stdout) })

	path := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(path, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	warnInsecurePerm(path, "TLS key file")
	if buf.Len() != 0 {
		t.Fatalf("a 0600 file warned: %q", buf.String())
	}

	if err := os.Chmod(path, 0o644); err != nil { //nolint:gosec // G302: the lax permission is the condition under test
		t.Fatal(err)
	}
	warnInsecurePerm(path, "TLS key file")
	if runtime.GOOS == "windows" {
		if buf.Len() != 0 {
			t.Fatalf("permission bits are not meaningful on Windows, yet it warned: %q", buf.String())
		}
		return
	}
	if want := "CONFIG: TLS key file " + path + " is group/other readable (0644) — run chmod 600 " + path; !strings.Contains(buf.String(), want) {
		t.Fatalf("warning = %q, want it to contain %q", buf.String(), want)
	}
}

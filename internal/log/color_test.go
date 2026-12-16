package log

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestColorDisabledForNonTerminal pins the color guard: a redirected writer
// — pipe, file, service manager — never receives ANSI escape bytes.
func TestColorDisabledForNonTerminal(t *testing.T) {
	m := NewLogger()
	var buf bytes.Buffer
	m.SetOutput(&buf)
	m.Info("CACHE: plain")
	if strings.ContainsRune(buf.String(), 0x1b) {
		t.Error("a non-terminal writer must not receive ANSI escapes")
	}
	if !strings.Contains(buf.String(), "CACHE: plain") {
		t.Error("the message itself must still be emitted")
	}
}

// TestNOColorDisablesColor pins the no-color.org convention: NO_COLOR wins
// even on a character device.
func TestNOColorDisablesColor(t *testing.T) {
	f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0) //nolint:gosec // G304: the null device
	if err != nil {
		t.Skipf("no null device: %v", err)
	}
	defer func() { _ = f.Close() }()
	if len(colorMapFor(f)) == 0 {
		t.Skip("the null device is not a character device here")
	}
	t.Setenv("NO_COLOR", "1")
	if len(colorMapFor(f)) != 0 {
		t.Error("NO_COLOR must disable color even on a character device")
	}
}

package dnscrypt

import (
	"bytes"
	"strings"
	"testing"
)

// TestChunkEscapedTXT_FourRunBoundary pins the R1 P2 fix: a 4-run of
// backslashes whose chunk boundary falls between its halves must NOT
// retreat into the run — the old escaped[end-1]=='\\' && escaped[end]=='\\'
// test retreated there, leaving an orphan first-half '\' at the chunk tail
// (the exact corruption the retreat exists to prevent).
func TestChunkEscapedTXT_FourRunBoundary(t *testing.T) {
	// 253 filler bytes + a 4-run: the first chunk boundary lands inside
	// the run (between its 2nd and 3rd backslash).
	escaped := make([]byte, 0, 257)
	escaped = append(escaped, bytes.Repeat([]byte{'x'}, 253)...)
	escaped = append(escaped, '\\', '\\', '\\', '\\')

	chunks := chunkEscapedTXT(escaped)
	if len(chunks) < 2 {
		t.Fatalf("expected at least 2 chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		trailing := strings.Count(c, "\\")
		// Every chunk must end on a complete pair: count the run at the
		// tail — it must be even (or zero).
		run := 0
		for j := len(c) - 1; j >= 0 && c[j] == '\\'; j-- {
			run++
		}
		if run%2 == 1 {
			t.Fatalf("chunk %d ends mid-pair (trailing run=%d): %q", i, run, c[max(0, len(c)-8):])
		}
		_ = trailing
	}
	joined := strings.Join(chunks, "")
	if joined != string(escaped) {
		t.Fatal("chunks do not reassemble the escaped stream")
	}
}

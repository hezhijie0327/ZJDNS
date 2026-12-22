package dnssec

import (
	"bytes"
	"errors"
	"testing"
)

// nestedIndefinite builds depth indefinite-length SEQUENCEs — the most
// compact deep BER at two bytes per level.
func nestedIndefinite(depth int) []byte {
	var b bytes.Buffer
	for range depth {
		b.Write([]byte{0x30, 0x80})
	}
	for range depth {
		b.Write([]byte{0x00, 0x00})
	}
	return b.Bytes()
}

// overrunHiding nests a tree behind a primitive that overruns its parent's
// boundary: readObject returns the parent's contentEnd, not the cursor, so
// the parser re-reads the primitive's content as the grandparent's children
// — one level shallower than the raw bytes suggest (the first byte of that
// content is the boundary itself). A walk that forgets the cursor reset sees
// depth 2 here and lets the tree through.
func overrunHiding(levels int) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x30, 0x80}) // grandparent: indefinite SEQUENCE
	b.Write([]byte{0x30, 0x04}) // parent: definite, content ends at offset 8
	n := levels * 4
	b.Write([]byte{0x04, 0x82, byte(n >> 8), byte(n)}) //nolint:gosec // G115: levels is a test constant, n fits two octets
	b.Write(nestedIndefinite(levels))
	b.Write([]byte{0x00, 0x00}) // grandparent's end-of-contents
	return b.Bytes()
}

func TestCheckBERDepth(t *testing.T) {
	_, p7s := loadRootAnchorFixture(t)
	tests := []struct {
		name    string
		ber     []byte
		tooDeep bool
	}{
		{"live fixture", p7s, false},
		{"empty", nil, false},
		// depth counts the enclosing constructed elements: a stack of
		// maxBERDepth+1 frames is still read, the next one is not.
		{"at the limit", nestedIndefinite(maxBERDepth + 1), false},
		{"one past the limit", nestedIndefinite(maxBERDepth + 2), true},
		{"far past the limit", nestedIndefinite(1000), true},
		{"hidden behind an overrun", overrunHiding(100), true},
		{"shallow overrun", overrunHiding(10), false},
		// Malformed input is the parser's to report, never this walk's.
		{"truncated tag", []byte{0x30, 0x80, 0x30}, false},
		{"truncated length", []byte{0x30, 0x82, 0x01}, false},
		{"length past the buffer", []byte{0x04, 0x7f, 0x01}, false},
		{"primitive indefinite", []byte{0x04, 0x80, 0x00, 0x00}, false},
		{"length of five octets", []byte{0x04, 0x85, 1, 2, 3, 4, 5}, false},
		{"indefinite never closed", []byte{0x30, 0x80, 0x02, 0x01, 0x00}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkBERDepth(tt.ber)
			if tt.tooDeep != errors.Is(err, errBERDepth) {
				t.Fatalf("checkBERDepth tooDeep = %v, want %v (err %v)", errors.Is(err, errBERDepth), tt.tooDeep, err)
			}
		})
	}
}

// TestVerifyRootAnchorCMSDeepNesting pins the guard on the real entry point:
// the depth verdict comes back as an error, not a fatal stack overflow.
// The walk is asserted first so a regressed guard fails here instead of
// reaching pkcs7.Parse with the deep blob.
func TestVerifyRootAnchorCMSDeepNesting(t *testing.T) {
	xml, _ := loadRootAnchorFixture(t)
	blob := nestedIndefinite(1000)
	if err := checkBERDepth(blob); !errors.Is(err, errBERDepth) {
		t.Fatalf("guard must reject before the parse: %v", err)
	}
	if err := verifyRootAnchorCMS(xml, blob); !errors.Is(err, errBERDepth) {
		t.Fatalf("deep blob must be refused by the depth guard, got %v", err)
	}
}

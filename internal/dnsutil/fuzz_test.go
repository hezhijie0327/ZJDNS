package dnsutil

import "testing"

// FuzzSkipWireName pins the wire-name walker's bounds: a successful walk
// ends at or after its start and inside the wire, whatever the bytes.
func FuzzSkipWireName(f *testing.F) {
	// example.com., a pointer to offset 0, a maximal-length name, malformed.
	f.Add([]byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, uint32(0))
	f.Add([]byte{0xc0, 0x00}, uint32(0))
	f.Add([]byte{0x3f, 'a', 0x3f, 'b', 0x3f, 'c', 0x3f, 'd', 0}, uint32(0))
	f.Add([]byte{0x40}, uint32(0))
	f.Add([]byte{1, 'a'}, uint32(0))
	f.Fuzz(func(t *testing.T, wire []byte, pos uint32) {
		off, ok := SkipWireName(wire, int(pos))
		if ok && (off < int(pos) || off > len(wire)) {
			t.Fatalf("SkipWireName(%d bytes, %d) = %d — outside the wire", len(wire), pos, off)
		}
	})
}

// FuzzDecompress feeds arbitrary bytes to the zstd decoder used on cached
// wires: corrupt input is an error, never a panic.
func FuzzDecompress(f *testing.F) {
	sample := make([]byte, 0, 4096)
	for i := range 2048 {
		sample = append(sample, byte(i%251))
	}
	f.Add(Compress(sample))
	f.Add(sample)
	f.Add([]byte{0x28, 0xb5, 0x2f, 0xfd})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		dst := make([]byte, 0, 4096)
		_, _ = Decompress(data, dst)
	})
}

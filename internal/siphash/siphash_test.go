package siphash

import (
	"encoding/binary"
	"math/bits"
	"slices"
	"testing"
)

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

// testRNG is a simple deterministic PRNG for repeatable random tests
// (SplitMix64).
type testRNG struct{ state uint64 }

// ---------------------------------------------------------------------------
// Test vectors
// ---------------------------------------------------------------------------

var (
	zeroKey = [16]byte{}
	refKey  = [16]byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	}
)

// golden tests from dchest/siphash.
var golden = []struct {
	key  *[16]byte
	msg  []byte
	want uint64
}{
	{&zeroKey, []byte{}, 0x1e924b9d737700d7},
	{&zeroKey, []byte("Hello world"), 0xc9e8a3021f3822d9},
	{&zeroKey, []byte("12345678123"), 0xf95d77ccdb0649f},
	{&zeroKey, make([]byte, 8), 0xe849e8bb6ffe2567},
	{&zeroKey, make([]byte, 1535), 0xe74d1c0ab64b2afa},
	{
		&refKey,
		[]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e},
		0xa129ca6149be45e5,
	},
}

// goldenRef is the SipHash reference implementation test vectors (LE byte order).
// Key = 00 01 02 ... 0f. Messages: empty, {00}, {00,01}, ..., {00..3e}.
// Each [8]byte is the LE encoding of the uint64 hash.  All 64 official
// vectors, generated from the authors' vectors.h (github.com/veorq/SipHash).
var goldenRef = [][]byte{
	{0x31, 0x0e, 0x0e, 0xdd, 0x47, 0xdb, 0x6f, 0x72}, // len=0
	{0xfd, 0x67, 0xdc, 0x93, 0xc5, 0x39, 0xf8, 0x74}, // len=1
	{0x5a, 0x4f, 0xa9, 0xd9, 0x09, 0x80, 0x6c, 0x0d}, // len=2
	{0x2d, 0x7e, 0xfb, 0xd7, 0x96, 0x66, 0x67, 0x85}, // len=3
	{0xb7, 0x87, 0x71, 0x27, 0xe0, 0x94, 0x27, 0xcf}, // len=4
	{0x8d, 0xa6, 0x99, 0xcd, 0x64, 0x55, 0x76, 0x18}, // len=5
	{0xce, 0xe3, 0xfe, 0x58, 0x6e, 0x46, 0xc9, 0xcb}, // len=6
	{0x37, 0xd1, 0x01, 0x8b, 0xf5, 0x00, 0x02, 0xab}, // len=7
	{0x62, 0x24, 0x93, 0x9a, 0x79, 0xf5, 0xf5, 0x93}, // len=8
	{0xb0, 0xe4, 0xa9, 0x0b, 0xdf, 0x82, 0x00, 0x9e}, // len=9
	{0xf3, 0xb9, 0xdd, 0x94, 0xc5, 0xbb, 0x5d, 0x7a}, // len=10
	{0xa7, 0xad, 0x6b, 0x22, 0x46, 0x2f, 0xb3, 0xf4}, // len=11
	{0xfb, 0xe5, 0x0e, 0x86, 0xbc, 0x8f, 0x1e, 0x75}, // len=12
	{0x90, 0x3d, 0x84, 0xc0, 0x27, 0x56, 0xea, 0x14}, // len=13
	{0xee, 0xf2, 0x7a, 0x8e, 0x90, 0xca, 0x23, 0xf7}, // len=14
	{0xe5, 0x45, 0xbe, 0x49, 0x61, 0xca, 0x29, 0xa1}, // len=15
	{0xdb, 0x9b, 0xc2, 0x57, 0x7f, 0xcc, 0x2a, 0x3f}, // len=16
	{0x94, 0x47, 0xbe, 0x2c, 0xf5, 0xe9, 0x9a, 0x69}, // len=17
	{0x9c, 0xd3, 0x8d, 0x96, 0xf0, 0xb3, 0xc1, 0x4b}, // len=18
	{0xbd, 0x61, 0x79, 0xa7, 0x1d, 0xc9, 0x6d, 0xbb}, // len=19
	{0x98, 0xee, 0xa2, 0x1a, 0xf2, 0x5c, 0xd6, 0xbe}, // len=20
	{0xc7, 0x67, 0x3b, 0x2e, 0xb0, 0xcb, 0xf2, 0xd0}, // len=21
	{0x88, 0x3e, 0xa3, 0xe3, 0x95, 0x67, 0x53, 0x93}, // len=22
	{0xc8, 0xce, 0x5c, 0xcd, 0x8c, 0x03, 0x0c, 0xa8}, // len=23
	{0x94, 0xaf, 0x49, 0xf6, 0xc6, 0x50, 0xad, 0xb8}, // len=24
	{0xea, 0xb8, 0x85, 0x8a, 0xde, 0x92, 0xe1, 0xbc}, // len=25
	{0xf3, 0x15, 0xbb, 0x5b, 0xb8, 0x35, 0xd8, 0x17}, // len=26
	{0xad, 0xcf, 0x6b, 0x07, 0x63, 0x61, 0x2e, 0x2f}, // len=27
	{0xa5, 0xc9, 0x1d, 0xa7, 0xac, 0xaa, 0x4d, 0xde}, // len=28
	{0x71, 0x65, 0x95, 0x87, 0x66, 0x50, 0xa2, 0xa6}, // len=29
	{0x28, 0xef, 0x49, 0x5c, 0x53, 0xa3, 0x87, 0xad}, // len=30
	{0x42, 0xc3, 0x41, 0xd8, 0xfa, 0x92, 0xd8, 0x32}, // len=31
	{0xce, 0x7c, 0xf2, 0x72, 0x2f, 0x51, 0x27, 0x71}, // len=32
	{0xe3, 0x78, 0x59, 0xf9, 0x46, 0x23, 0xf3, 0xa7}, // len=33
	{0x38, 0x12, 0x05, 0xbb, 0x1a, 0xb0, 0xe0, 0x12}, // len=34
	{0xae, 0x97, 0xa1, 0x0f, 0xd4, 0x34, 0xe0, 0x15}, // len=35
	{0xb4, 0xa3, 0x15, 0x08, 0xbe, 0xff, 0x4d, 0x31}, // len=36
	{0x81, 0x39, 0x62, 0x29, 0xf0, 0x90, 0x79, 0x02}, // len=37
	{0x4d, 0x0c, 0xf4, 0x9e, 0xe5, 0xd4, 0xdc, 0xca}, // len=38
	{0x5c, 0x73, 0x33, 0x6a, 0x76, 0xd8, 0xbf, 0x9a}, // len=39
	{0xd0, 0xa7, 0x04, 0x53, 0x6b, 0xa9, 0x3e, 0x0e}, // len=40
	{0x92, 0x59, 0x58, 0xfc, 0xd6, 0x42, 0x0c, 0xad}, // len=41
	{0xa9, 0x15, 0xc2, 0x9b, 0xc8, 0x06, 0x73, 0x18}, // len=42
	{0x95, 0x2b, 0x79, 0xf3, 0xbc, 0x0a, 0xa6, 0xd4}, // len=43
	{0xf2, 0x1d, 0xf2, 0xe4, 0x1d, 0x45, 0x35, 0xf9}, // len=44
	{0x87, 0x57, 0x75, 0x19, 0x04, 0x8f, 0x53, 0xa9}, // len=45
	{0x10, 0xa5, 0x6c, 0xf5, 0xdf, 0xcd, 0x9a, 0xdb}, // len=46
	{0xeb, 0x75, 0x09, 0x5c, 0xcd, 0x98, 0x6c, 0xd0}, // len=47
	{0x51, 0xa9, 0xcb, 0x9e, 0xcb, 0xa3, 0x12, 0xe6}, // len=48
	{0x96, 0xaf, 0xad, 0xfc, 0x2c, 0xe6, 0x66, 0xc7}, // len=49
	{0x72, 0xfe, 0x52, 0x97, 0x5a, 0x43, 0x64, 0xee}, // len=50
	{0x5a, 0x16, 0x45, 0xb2, 0x76, 0xd5, 0x92, 0xa1}, // len=51
	{0xb2, 0x74, 0xcb, 0x8e, 0xbf, 0x87, 0x87, 0x0a}, // len=52
	{0x6f, 0x9b, 0xb4, 0x20, 0x3d, 0xe7, 0xb3, 0x81}, // len=53
	{0xea, 0xec, 0xb2, 0xa3, 0x0b, 0x22, 0xa8, 0x7f}, // len=54
	{0x99, 0x24, 0xa4, 0x3c, 0xc1, 0x31, 0x57, 0x24}, // len=55
	{0xbd, 0x83, 0x8d, 0x3a, 0xaf, 0xbf, 0x8d, 0xb7}, // len=56
	{0x0b, 0x1a, 0x2a, 0x32, 0x65, 0xd5, 0x1a, 0xea}, // len=57
	{0x13, 0x50, 0x79, 0xa3, 0x23, 0x1c, 0xe6, 0x60}, // len=58
	{0x93, 0x2b, 0x28, 0x46, 0xe4, 0xd7, 0x06, 0x66}, // len=59
	{0xe1, 0x91, 0x5f, 0x5c, 0xb1, 0xec, 0xa4, 0x6c}, // len=60
	{0xf3, 0x25, 0x96, 0x5c, 0xa1, 0x6d, 0x62, 0x9f}, // len=61
	{0x57, 0x5f, 0xf2, 0x8e, 0x60, 0x38, 0x1b, 0xe5}, // len=62
	{0x72, 0x45, 0x06, 0xeb, 0x4c, 0x32, 0x8a, 0x95}, // len=63
}

// ---------------------------------------------------------------------------
// Reference implementation (test oracle)
// ---------------------------------------------------------------------------

// referenceSum64 is the previous implementation, kept as a test oracle.
func referenceSum64(key *[16]byte, msg []byte) uint64 {
	k0 := binary.LittleEndian.Uint64(key[0:8])
	k1 := binary.LittleEndian.Uint64(key[8:16])

	v0 := k0 ^ 0x736f6d6570736575
	v1 := k1 ^ 0x646f72616e646f6d
	v2 := k0 ^ 0x6c7967656e657261
	v3 := k1 ^ 0x7465646279746573

	b := uint64(len(msg)) << 56

	for len(msg) >= 8 {
		m := binary.LittleEndian.Uint64(msg)
		v3 ^= m
		sipRoundRef(&v0, &v1, &v2, &v3)
		sipRoundRef(&v0, &v1, &v2, &v3)
		v0 ^= m
		msg = msg[8:]
	}

	var last uint64
	for i, m := range slices.Backward(msg) {
		last |= uint64(m) << (i * 8)
	}
	last |= b

	v3 ^= last
	sipRoundRef(&v0, &v1, &v2, &v3)
	sipRoundRef(&v0, &v1, &v2, &v3)
	v0 ^= last

	v2 ^= 0xff
	sipRoundRef(&v0, &v1, &v2, &v3)
	sipRoundRef(&v0, &v1, &v2, &v3)
	sipRoundRef(&v0, &v1, &v2, &v3)
	sipRoundRef(&v0, &v1, &v2, &v3)

	return v0 ^ v1 ^ v2 ^ v3
}

func sipRoundRef(v0, v1, v2, v3 *uint64) {
	*v0 += *v1
	*v2 += *v3
	*v1 = bits.RotateLeft64(*v1, 13)
	*v3 = bits.RotateLeft64(*v3, 16)
	*v1 ^= *v0
	*v3 ^= *v2
	*v0 = bits.RotateLeft64(*v0, 32)
	*v2 += *v1
	*v0 += *v3
	*v1 = bits.RotateLeft64(*v1, 17)
	*v3 = bits.RotateLeft64(*v3, 21)
	*v1 ^= *v2
	*v3 ^= *v0
	*v2 = bits.RotateLeft64(*v2, 32)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// toUint64LE converts 8 bytes (little-endian) to uint64.
func toUint64LE(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

func newTestRNG(seed uint64) *testRNG { return &testRNG{state: seed} }

func (r *testRNG) Uint64() uint64 {
	r.state += 0x9e3779b97f4a7c15
	z := r.state
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestVectors_Golden(t *testing.T) {
	for i, g := range golden {
		got := Sum64(g.key, g.msg)
		if got != g.want {
			t.Errorf("golden[%d]: got %016x, want %016x", i, got, g.want)
		}
	}
}

func TestVectors_GoldenRef(t *testing.T) {
	// The official set has 64 vectors; a shorter table is a truncated one.
	if len(goldenRef) != 64 {
		t.Fatalf("goldenRef has %d vectors, want the 64 official ones", len(goldenRef))
	}
	k0, k1 := toUint64LE(refKey[0:8]), toUint64LE(refKey[8:16])
	msg := make([]byte, 0, 64)
	for i, wantBytes := range goldenRef {
		want := toUint64LE(wantBytes)
		if got := Sum64(&refKey, msg); got != want {
			t.Errorf("goldenRef len=%d: got %016x, want %016x", len(msg), got, want)
		}
		if got := hash(k0, k1, msg); got != want {
			t.Errorf("goldenRef len=%d: Hash got %016x, want %016x", len(msg), got, want)
		}
		msg = append(msg, byte(i))
	}
}

func TestSum64_NilKeyPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a nil key must panic, never return a MAC anybody can forge")
		}
	}()
	Sum64(nil, []byte("anything"))
}

func TestHash_MatchesSum64(t *testing.T) {
	for _, g := range golden {
		k0 := toUint64LE(g.key[0:8])
		k1 := toUint64LE(g.key[8:16])
		a := Sum64(g.key, g.msg)
		b := hash(k0, k1, g.msg)
		if a != b || a != g.want {
			t.Errorf("Sum64=%016x Hash=%016x want=%016x", a, b, g.want)
		}
	}
}

func TestEquivalence_Random(t *testing.T) {
	rng := newTestRNG(0x9e3779b97f4a7c15)
	for i := range 1000 {
		var key [16]byte
		for j := range key {
			key[j] = byte(rng.Uint64()) //nolint:gosec // test-only: truncation to byte is intentional
		}
		msgLen := int(rng.Uint64() % 256)
		msg := make([]byte, msgLen)
		for j := range msg {
			msg[j] = byte(rng.Uint64()) //nolint:gosec // test-only: truncation to byte is intentional
		}

		got := Sum64(&key, msg)
		want := referenceSum64(&key, msg)
		if got != want {
			t.Fatalf("mismatch at iteration %d (len=%d): got %016x, want %016x", i, len(msg), got, want)
		}
	}
}

func TestCrossCheck_dchest(t *testing.T) {
	// Verify our hash matches dchest/siphash.Hash for the reference vectors.
	// These are pre-computed via: go run -mod=mod ... dchest/siphash.Hash(k0,k1,msg)
	//
	// Cross-check: our Hash(k0=LE(key), k1=LE(key+8), msg) must match dchest.
	// We verify via the golden table which is copied from dchest/siphash.
	for _, g := range golden {
		k0 := toUint64LE(g.key[0:8])
		k1 := toUint64LE(g.key[8:16])

		got := hash(k0, k1, g.msg)
		if got != g.want {
			t.Errorf("Hash mismatch for len=%d: got %016x, want %016x",
				len(g.msg), got, g.want)
		}
	}
}

func TestHexDecode(t *testing.T) {
	// Sanity: verify toUint64LE is consistent with encoding/binary.
	for i := range 10 {
		key := make([]byte, 16)
		for j := range key {
			key[j] = byte(i + j)
		}
		a := binary.LittleEndian.Uint64(key[0:8])
		b := toUint64LE(key[0:8])
		if a != b {
			t.Errorf("toUint64LE mismatch at %d: %016x != %016x", i, a, b)
		}
	}
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

func BenchmarkSum64_8(b *testing.B)    { benchSum64(b, 8) }
func BenchmarkSum64_64(b *testing.B)   { benchSum64(b, 64) }
func BenchmarkSum64_256(b *testing.B)  { benchSum64(b, 256) }
func BenchmarkSum64_1024(b *testing.B) { benchSum64(b, 1024) }

func benchSum64(b *testing.B, size int) {
	var key [16]byte
	msg := make([]byte, size)
	b.SetBytes(int64(size))
	b.ResetTimer()
	for range b.N {
		_ = Sum64(&key, msg)
	}
}

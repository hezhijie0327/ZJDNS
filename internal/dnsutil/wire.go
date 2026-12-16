package dnsutil

import (
	_ "embed"
	"encoding/binary"
	"fmt"

	"codeberg.org/miekg/dns"
	"github.com/klauspost/compress/zstd"
)

// zstdCompressLevel is SpeedFastest: with the dictionary the fastest level
// lands within ~1% of SpeedDefault's ratio at ~40% lower encode CPU.
const zstdCompressLevel = zstd.SpeedFastest

// zstdEncoderConcurrency caps the encoder pool size.  klauspost's Encoder
// keeps one ~1MB encoder per concurrent EncodeAll (default: GOMAXPROCS) —
// DNS wire messages are tiny and compress in microseconds, so 4 concurrent
// compressors are far beyond the actual need; the cap bounds resident
// memory to ~4MB instead of ~20MB+ on multi-core hosts.
const zstdEncoderConcurrency = 4

// zstdDict is a trained dictionary for small DNS wire-format frames
// (wire_dict.bin).  Cached wires above the compression threshold are only a
// few hundred bytes — too small for zstd to build useful entropy tables from
// scratch (it barely beat 4:5).  A dictionary pre-seeds those tables with
// DNS's repetitive structure (headers, type/class/TTL windows, RRSIG/NSEC
// shapes, common labels): on a representative corpus of packed responses
// (A/AAAA/CNAME/MX/TXT/NS/SOA/DNSSEC, 258–692B) it cuts the compressed size
// a further ~2.6× (75.7% → 29.4% of raw) while making encode ~7% and decode
// ~2× FASTER at SpeedFastest — the dictionary shifts the level tradeoff so
// the fastest level beats the old default on both axes.
//
// Regenerate with a corpus of packed >256B response wires (see the
// benchmark corpus recipe in the wire compression benchmarks):
//
//	zstd --train corpus/*.bin --maxdict=16K -o wire_dict.bin
//
// Compat: frames written WITHOUT the dictionary (entries persisted by older
// versions) decode fine through the dict-configured decoder, so upgrading
// keeps old spill files readable.  The reverse is rejected ("unknown
// dictionary") — never swap the embedded dict for an incompatible one
// without keeping the previous dict loaded via WithDecoderDicts as well.
//
//go:embed wire_dict.bin
var zstdDict []byte

// zstd encoder/decoder for wire format compression. Created once, reused forever.
var (
	zstdEncoder *zstd.Encoder
	zstdDecoder *zstd.Decoder
)

func init() {
	var err error
	zstdEncoder, err = zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstdCompressLevel),
		zstd.WithEncoderConcurrency(zstdEncoderConcurrency),
		zstd.WithEncoderDict(zstdDict),
	)
	if err != nil {
		panic(fmt.Sprintf("zstd encoder init: %v", err))
	}
	zstdDecoder, err = zstd.NewReader(nil, zstd.WithDecoderDicts(zstdDict))
	if err != nil {
		panic(fmt.Sprintf("zstd decoder init: %v", err))
	}
}

// Compress compresses data with zstd. Returns nil for empty input.
func Compress(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	return zstdEncoder.EncodeAll(data, nil)
}

// Decompress decompresses data with zstd.  Returns nil for empty input.
// When dst has enough capacity it is reused as the output buffer (avoids
// allocation on the hot path); pass nil to always allocate fresh.
func Decompress(data, dst []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	return zstdDecoder.DecodeAll(data, dst[:0])
}

// WithWirePrefix wraps a raw DNS message into fork-style Msg.Data: a fresh
// buffer holding the 2-byte length prefix + the message.  For decryptors and
// parsers that produce bare wire bytes (DNSCrypt, compression-point walks)
// feeding an Unpack or a frame writer.
func WithWirePrefix(msg []byte) []byte {
	out := make([]byte, dns.MsgPrefixSize+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg))) //nolint:gosec // G115: DNS message — protocol-bounded uint16
	copy(out[dns.MsgPrefixSize:], msg)
	return out
}

// SkipWireName returns the offset after the domain name at pos in a packed
// DNS message body (bare wire — no Msg.Data length prefix).  Handles both
// label sequences and compression pointers (RFC 1035 §4.1.4).  Returns
// ok=false when the walk runs past the wire end.
// The single shared implementation for handler_bridge.go truncation and the cache's
// TTL-offset scans — the walk semantics must not diverge between them.
func SkipWireName(wire []byte, pos int) (int, bool) {
	for {
		if pos >= len(wire) {
			return 0, false
		}
		l := wire[pos]
		if l == 0 {
			return pos + 1, true
		}
		if l&0xC0 == 0xC0 {
			// Compression pointer — skip 2 bytes, name ends here.  Both
			// pointer bytes must be on the wire: a truncated pointer would
			// return an out-of-range offset its callers slice by.
			if pos+1 >= len(wire) {
				return 0, false
			}
			return pos + 2, true
		}
		// Label: l bytes of label data.
		pos += int(l) + 1
	}
}

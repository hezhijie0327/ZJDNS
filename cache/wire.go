// DNS wire-format helpers for pre-packed cache entries: TTL-offset
// pooling and scanning, DNSSEC detection, zstd frame detection, and RR
// section utilities.
package cache

import (
	"encoding/binary"
	"sync"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// decompressBufPool reuses byte slices for zstd decompression on the
// cache-hit hot path, reducing GC pressure.
var decompressBufPool = sync.Pool{
	New: func() any { b := make([]byte, decompressBufCap); return &b },
}

// ttloOffsetsPool reuses the per-hit TTL-offset slice (2 bytes per RR).
// The pool stores *[maxTTLOffsets]uint16: the array pointer IS the pooled
// currency — AcquireTTLOffsets slices it and ReleaseTTLOffsets converts the
// returned buffer straight back, both boxing an existing pointer (zero heap
// traffic).  A slice-valued pool would need the release side to take the
// address of a local slice header, which escapes (a heap allocation on
// every cache-hit release).
var ttloOffsetsPool = sync.Pool{New: func() any { return new([maxTTLOffsets]uint16) }}

// AcquireTTLOffsets returns a slice of length n from the pool.  The pool
// entries are NOT zeroed on reuse — callers must overwrite every element
// before use (Get writes all n offsets before serving).
func AcquireTTLOffsets(n int) []uint16 {
	if n > maxTTLOffsets {
		return make([]uint16, n)
	}
	arr := ttloOffsetsPool.Get().(*[maxTTLOffsets]uint16)
	return arr[:n]
}

// ReleaseTTLOffsets returns a pooled offset slice.  Slices grown beyond the
// pool cap are dropped rather than grown in place.
func ReleaseTTLOffsets(s []uint16) {
	if cap(s) == maxTTLOffsets {
		ttloOffsetsPool.Put((*[maxTTLOffsets]uint16)(s[:maxTTLOffsets]))
	}
}

// isZstdCompressed reports whether data starts with the zstd frame magic
// (0x28 0xB5 0x2F 0xFD).  The BLOB's wire portion is stored raw below the
// compression threshold and zstd-compressed above it — this distinguishes
// the two within format 0x03 without a prefix byte.
func isZstdCompressed(data []byte) bool {
	return len(data) >= 4 &&
		data[0] == 0x28 && data[1] == 0xB5 && data[2] == 0x2F && data[3] == 0xFD
}

// scanWireRRs walks a packed DNS response's bare message: it skips the
// question section, then records the byte offset of every TTL field and
// reports whether any RR is a DNSSEC proof type (RRSIG/NSEC/NSEC3/DNSKEY/DS).
// One walk replaces the two the Set path used to pay — the offset table and
// the DO=0 serve-gate flag come from the same pass.  The only caller
// supplies a full packed message; the len < 12 check keeps the helper safe
// standalone.  The returned slice is pool-owned — release with
// ReleaseTTLOffsets when done.
func scanWireRRs(wire []byte) (offsets []uint16, hasDNSSEC bool) {
	if len(wire) < 12 {
		return nil, false
	}
	// Skip the question section: it is the first name in the message (never
	// a compression pointer), followed by QTYPE+QCLASS.
	pos, ok := zdnsutil.SkipWireName(wire, 12)
	if !ok {
		return nil, false
	}
	pos += 4 // QTYPE(2) + QCLASS(2)
	offsets = AcquireTTLOffsets(0)
	for pos+10 <= len(wire) {
		// Skip the owner name (may include compression pointers).
		off, ok := zdnsutil.SkipWireName(wire, pos)
		if !ok || off+10 > len(wire) {
			break
		}
		typ := binary.BigEndian.Uint16(wire[off:])
		switch typ {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeDNSKEY, dns.TypeDS:
			hasDNSSEC = true
		}
		ttlOff := off + 4                         // TYPE(2) + CLASS(2) = 4 bytes after name
		offsets = append(offsets, uint16(ttlOff)) //nolint:gosec // G115: wire format offset bounded by message size
		rdLen := int(binary.BigEndian.Uint16(wire[off+8:]))
		pos = off + 10 + rdLen // name + TYPE/CLASS/TTL/RDLENGTH(10) + RDATA
	}
	return offsets, hasDNSSEC
}

// cacheTTL returns the TTL for a cache entry, or 0 when the response must
// not be cached at all.
//
// Positive responses use the smallest TTL across all RR sections (RFC 2181
// §5.2: an RRset with inconsistent TTLs is treated as if every record had the
// lowest — a single zero-TTL record therefore clamps the whole entry to 0;
// an MSB-set TTL is positive per RFC 8767 §4, reversing §8, and is capped
// like any other). Negative responses (empty Answer
// section) use min(SOA MINIMUM field, SOA TTL) per RFC 2308 §5, and are not
// cached without an SOA (RFC 2308 §5). The result is capped at
// DefaultMaxCacheableTTL (RFC 8767 §4).
func cacheTTL(answer, authority, additional []dns.RR) int {
	if len(answer) == 0 {
		for _, rr := range authority {
			if soa, ok := rr.(*dns.SOA); ok {
				neg := min(min(soa.Hdr.TTL, soa.Minttl), config.DefaultMaxCacheableTTL)
				return int(neg) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
			}
		}
		// RFC 2308 §5: a negative response without an SOA SHOULD NOT be
		// cached.
		return 0
	}
	minT := ^uint32(0) // no record seen yet
	for _, rrs := range [][]dns.RR{answer, authority, additional} {
		for _, rr := range rrs {
			if rr == nil {
				continue
			}
			// RFC 6891 §6.1.2: the OPT pseudo-record's TTL field is not a
			// TTL — it carries ext-rcode/flags (usually 0).  A non-standard
			// OPT that survives Unpack in the additional section (e.g.
			// class < 512) must not zero the whole response's cache TTL.
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			if t := rr.Header().TTL; t == 0 {
				return 0
			} else if t < minT {
				minT = t
			}
		}
	}
	return int(min(minT, config.DefaultMaxCacheableTTL))
}

// cloneFoldNoOPT returns a deep copy of rrs excluding OPT pseudo-records,
// folding owner/rdata names to lowercase in the same walk.  OPT records
// carry transport-layer padding which has no semantic value but can occupy
// up to 468 bytes per encrypted response.  The input slice belongs to the
// caller, so filtering must not modify it in place.
func cloneFoldNoOPT(rrs []dns.RR) []dns.RR {
	n := 0
	for _, rr := range rrs {
		if dns.RRToType(rr) != dns.TypeOPT {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	out := make([]dns.RR, n)
	j := 0
	for _, rr := range rrs {
		if dns.RRToType(rr) != dns.TypeOPT {
			out[j] = zdnsutil.FoldRR(rr.Clone())
			j++
		}
	}
	return out
}

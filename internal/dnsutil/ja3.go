package dnsutil

import (
	"strconv"
	"strings"

	eTLS "gitlab.com/go-extension/tls"
)

// IsGREASE reports an RFC 8701 value: the two bytes equal, low nibble 0xa.
func IsGREASE(v uint16) bool {
	return byte(v>>8) == byte(v) && byte(v)&0x0f == 0x0a //nolint:gosec // G115: both bytes of the uint16 are the test itself
}

// JA3 renders a ClientHello in JA3's string form from its wire-order lists:
// version,ciphers,extensions,groups,point-formats, joined with "-".  GREASE
// values are left out (RFC 8701) — they differ per hello, and kept in they
// would give every connection from one client a fingerprint of its own.  A
// hash is not applied: the raw string is what an operator can read a
// client's TLS library off, and what a fingerprint preset documents itself
// with, so a logged line can be compared against a preset directly.
func JA3(version uint16, ciphers, extensions, groups []uint16, points []uint8) string {
	var b strings.Builder
	b.Grow(96) // a typical hello lists ~12 ciphers, ~13 extensions, ~4 groups
	b.WriteString(strconv.FormatUint(uint64(version), 10))
	b.WriteByte(',')
	writeJA16(&b, ciphers)
	b.WriteByte(',')
	writeJA16(&b, extensions)
	b.WriteByte(',')
	writeJA16(&b, groups)
	b.WriteByte(',')
	for i, p := range points {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(strconv.FormatUint(uint64(p), 10))
	}
	return b.String()
}

// writeJA16 appends the non-GREASE values joined with "-".
func writeJA16(b *strings.Builder, vs []uint16) {
	first := true
	for _, v := range vs {
		if IsGREASE(v) {
			continue
		}
		if !first {
			b.WriteByte('-')
		}
		first = false
		b.WriteString(strconv.FormatUint(uint64(v), 10))
	}
}

// MaxUint16 returns the greatest non-GREASE value of vs, or 0 when none —
// a client may salt supported_versions with GREASE (RFC 8701), and a
// fingerprint's version field must not read one of those as a version.
func MaxUint16(vs []uint16) uint16 {
	var m uint16
	for _, v := range vs {
		if !IsGREASE(v) && v > m {
			m = v
		}
	}
	return m
}

// ClientHelloJA3 renders a received eTLS ClientHello in JA3 string form
// (JA3) for the handshake log — the version is the greatest the client
// offered (772 for a TLS 1.3 hello), the convention tlsfinger records its
// presets with, so a logged line compares against a preset directly.  The
// dedicated TLS server and the shared-port callback log through this one
// renderer.
func ClientHelloJA3(info *eTLS.ClientHelloInfo) string {
	groups := make([]uint16, len(info.SupportedCurves))
	for i, c := range info.SupportedCurves {
		groups[i] = uint16(c)
	}
	return JA3(MaxUint16(info.SupportedVersions), info.CipherSuites, info.Extensions, groups, info.SupportedPoints)
}

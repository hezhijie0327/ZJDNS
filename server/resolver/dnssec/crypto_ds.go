// DS digest computation (RFC 4034 §5.1.4): the one site that turns a DNSKEY
// into a DS record, for every digest type the validator supports.

package dnssec

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/emmansun/gmsm/sm3"
	"github.com/tarantool/go-gostcrypto/streebog"
)

func stringsEqualHex(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'F' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'F' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// dsDigestInput builds the RFC 4034 §5.1.4 digest input: the canonical
// (lowercased) owner name in uncompressed wire format followed by the
// DNSKEY RDATA (Flags | Protocol | Algorithm | Public Key). Returns nil
// when the public key is not valid base64 — mirrors ToDS returning nil
// on unencodable RDATA.
func dsDigestInput(dnskey *dns.DNSKEY) []byte {
	pub, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return nil
	}
	name := dnsutil.Canonical(dnskey.Header().Name)
	size := 5 + len(pub) // label terminator + Flags(2) + protocol + algorithm + key
	var labels []string
	if name != "." { // Split(".") returns the root label itself
		labels = dnsutil.Split(name)
		for _, l := range labels {
			size += 1 + len(l)
		}
	}
	buf := make([]byte, 0, size)
	for _, l := range labels {
		buf = append(buf, byte(len(l))) //nolint:gosec // G115: label length ≤ 63 per RFC 1035 §2.3.4
		buf = append(buf, l...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, dnskey.Flags)
	buf = append(buf, dnskey.Protocol, dnskey.Algorithm)
	return append(buf, pub...)
}

// dsDigest hashes the RFC 4034 §5.1.4 digest input of dnskey under one of
// the digest algorithms miekg/dns's ToDS cannot compute: GOST R 34.11-2012 /
// Streebog-256 (RFC 9558, digest type 5) and SM3 (RFC 9563, digest type 6).
// Returns nil for any other type or an unencodable key.
func dsDigest(dnskey *dns.DNSKEY, digestType uint8) []byte {
	input := dsDigestInput(dnskey)
	if input == nil {
		return nil
	}
	switch digestType {
	case dns.GOST2012:
		sum := streebog.Sum256(input)
		return sum[:]
	case dns.SM3:
		sum := sm3.Sum(input)
		return sum[:]
	}
	return nil
}

// ComputeDS derives the DS record for dnskey under digestType — the one DS
// digest site. miekg/dns's ToDS computes SHA-1/256/384 only, so GOST R
// 34.11-2012 and SM3 are routed through dsDigest here. Every caller that
// turns a key into a digest goes through this function: the delegation
// match and the RFC 7958 anchor load. Returns nil for a digest type
// isSupportedDSDigest rejects.
func ComputeDS(dnskey *dns.DNSKEY, digestType uint8) *dns.DS {
	if ds := dnskey.ToDS(digestType); ds != nil {
		return ds
	}
	digest := dsDigest(dnskey, digestType)
	if digest == nil {
		return nil
	}
	return &dns.DS{
		Hdr:        dns.Header{Name: dnskey.Header().Name, Class: dnskey.Header().Class, TTL: dnskey.Header().TTL},
		KeyTag:     dnskey.KeyTag(),
		Algorithm:  dnskey.Algorithm,
		DigestType: digestType,
		Digest:     hex.EncodeToString(digest),
	}
}

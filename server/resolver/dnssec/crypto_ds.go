// DS / digest-algorithm verification and DNSKEY-set verification:
// RFC 4035 §5.2 digest matching, delegated-algorithm families
// (SM2/SM3, ED448, ECC-GOST12), and the trust-anchored DNSKEY RRset check.

package dnssec

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"zjdns/edns"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
	curves "github.com/tarantool/go-gostcrypto/gost3410curves"
	"github.com/tarantool/go-gostcrypto/gost3410sign"
	"github.com/tarantool/go-gostcrypto/streebog"
)

const (
	// ECC-GOST12 wire widths (RFC 9558 §5): a public key is "x | y" and a
	// signature "s | r" — two 32-octet coordinates each.
	gost2012PublicKeyLen = 64
	gost2012SignatureLen = 64

	// gost2012CurveOID is id-tc26-gost-3410-2012-256-paramSetA (RFC 7836
	// §4.1), the one parameter set RFC 9558 §2 selects for algorithm 23.
	gost2012CurveOID = "1.2.643.7.1.2.1.1.1"
)

// SupportedAlgorithms is the validator's own RFC 6975 understanding: the
// signing algorithms (DAU), DS digest algorithms (DHU) and NSEC3 hash
// algorithms (N3U) it verifies.  Derived from the predicates themselves, so
// the list cannot drift from what the validator accepts.  A validating
// resolver unions it with the stub's lists on its outgoing queries
// (RFC 6975 §4.2.1).
var SupportedAlgorithms = edns.AlgoSignal{
	DAU: supportedAlgorithms(isVerifiedAlgorithm),
	DHU: supportedAlgorithms(isSupportedDSDigest),
	N3U: supportedAlgorithms(isSupportedNSEC3Hash),
}

// gost2012Curve is the RFC 9558 parameter set, resolved once — the library
// mints a fresh curve per CurveByOID call.
var gost2012Curve = mustGOST2012Curve()

// isSupportedDS reports whether this validator supports both the digest type
// and the DNSKEY algorithm referenced by ds (RFC 4035 §5.2).
func isSupportedDS(ds *dns.DS) bool {
	if ds == nil {
		return false
	}
	return isSupportedDSDigest(ds.DigestType) && isVerifiedAlgorithm(ds.Algorithm)
}

// supportedAlgorithms lists every algorithm number ok accepts.
func supportedAlgorithms(ok func(uint8) bool) []byte {
	var out []byte
	for alg := range 256 {
		if ok(uint8(alg)) {
			out = append(out, byte(alg))
		}
	}
	return out
}

func isVerifiedAlgorithm(alg uint8) bool {
	return nativelyVerified(alg) || delegatedVerified(alg)
}

func isSupportedDSDigest(digestType uint8) bool {
	switch digestType {
	case dns.SHA1, dns.SHA256, dns.SHA384, dns.GOST2012, dns.SM3:
		return true
	}
	return false
}

func isSupportedNSEC3Hash(hashAlg uint8) bool {
	return hashAlg == dns.SHA1
}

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

// mustGOST2012Curve resolves gost2012CurveOID. A build against a library
// that no longer ships the parameter set must fail at init, not at the
// first ECC-GOST12 signature.
func mustGOST2012Curve() *curves.Curve {
	c, err := curves.CurveByOID(gost2012CurveOID)
	if err != nil {
		panic(fmt.Errorf("gost 2012 parameter set lookup failed: %w", err))
	}
	return c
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

// nativelyVerified reports whether miekg/dns verifies the algorithm inside
// RRSIG.Verify.  Everything else falls through to SignOption.VerifyFunc, of
// which SM2SM3, ED448 and ECC-GOST12 have validators here (verifyDelegated).
func nativelyVerified(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.MLDSA44:
		return true
	}
	return false
}

// verifySM2SM3 verifies an RFC 9563 (algorithm 17) RRSIG: the standard
// GM/T 0003.2 §6 SM2 signature with the default user ID over the DNSSEC
// signed data.  The DNSKEY carries the bare "x | y" point (§4.1) and the
// RRSIG the fixed-width "r | s" (§4.2); gmsm parses the SEC 1 prefixed
// point and verifies the ASN.1 DER form, so both are converted here.
//
// The RFC 9563 §6 example zone is internally inconsistent (private key does
// not match the DNSKEY, the DS key tag disagrees, one RRSIG is truncated),
// so the regression coverage in sm2sm3_test.go is roundtrip-based.
func verifySM2SM3(k *dns.DNSKEY, message, sig []byte) bool {
	if k.Algorithm != dns.SM2SM3 || len(sig) != sm2SignatureLen {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != sm2PublicKeyLen {
		return false
	}
	point := make([]byte, sm2PublicKeyLen+1)
	point[0] = sec1Uncompressed
	copy(point[1:], pub)
	pk, err := sm2.NewPublicKey(point)
	if err != nil {
		return false
	}
	der, err := asn1.Marshal(sm2SigASN1{
		R: new(big.Int).SetBytes(sig[:sm2SignatureLen/2]),
		S: new(big.Int).SetBytes(sig[sm2SignatureLen/2:]),
	})
	if err != nil {
		return false
	}
	return sm2.VerifyASN1WithSM2(pk, nil, message, der)
}

// delegatedVerified reports whether SignOption.VerifyFunc verifies the
// algorithm (see verifyDelegated); combined with nativelyVerified it fixes
// the EDE classification of every DNSSEC algorithm number.
func delegatedVerified(alg uint8) bool {
	switch alg {
	case dns.SM2SM3, dns.ED448, dns.ECCGOST12:
		return true
	}
	return false
}

// verifyDelegated routes the algorithms miekg/dns cannot verify natively to
// their validators: SM2SM3 (RFC 9563, via gmsm), ED448 (RFC 8080, via
// circl — the library's own VerifyFunc documentation sketches exactly this
// hook for Ed448) and ECC-GOST12 (RFC 9558, via go-gostcrypto).  Every
// other algorithm returns false and surfaces as EDE 1 (Unsupported DNSKEY
// Algorithm).
func verifyDelegated(k *dns.DNSKEY, message, sig []byte) bool {
	switch k.Algorithm {
	case dns.SM2SM3:
		return verifySM2SM3(k, message, sig)
	case dns.ED448:
		return verifyED448(k, message, sig)
	case dns.ECCGOST12:
		return verifyGOST2012(k, message, sig)
	}
	return false
}

// verifyED448 verifies an RFC 8080 §3 RRSIG: PureEdDSA over the signed data
// with an empty context; the DNSKEY public key and the RRSIG signature are
// the raw 57- and 114-octet wire blobs.
func verifyED448(k *dns.DNSKEY, message, sig []byte) bool {
	if k.Algorithm != dns.ED448 || len(sig) != ed448SignatureLen {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed448PublicKeyLen {
		return false
	}
	return ed448.Verify(pub, message, sig, "")
}

// gost2012Digest hashes message the way the GOST R 34.10-2012 verifier
// consumes it. Streebog returns the digest in the byte order every
// implementation uses (gost-engine's, and the one the RFC 9558 DS example
// pins), but the signature algorithm reads it as a little-endian integer —
// the alpha of RFC 7091 §6.1 step 2 — while the library reads its digest
// argument big-endian, hence the reversal (the bridge the library's own
// x509gost package applies too).
func gost2012Digest(message []byte) []byte {
	sum := streebog.Sum256(message)
	digest := sum[:]
	slices.Reverse(digest)
	return digest
}

// verifyGOST2012 verifies an RFC 9558 (algorithm 23) RRSIG: GOST R 34.10-2012
// (RFC 7091 §6.2) over Streebog-256 (RFC 6986) of the DNSSEC signed data, on
// parameter set A.  The DNSKEY carries the bare "x | y" (§2) and the RRSIG
// "s | r" (§3.1): the coordinates are little-endian, each signature half
// big-endian — the layout of the RFC 9558 example, which is what signers
// emit.  The library rejects an off-curve public key and an r or s outside
// [1, q-1] before any arithmetic.
func verifyGOST2012(k *dns.DNSKEY, message, sig []byte) bool {
	if k.Algorithm != dns.ECCGOST12 || len(sig) != gost2012SignatureLen {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != gost2012PublicKeyLen {
		return false
	}
	return gost3410sign.VerifyDigest(gost2012Curve, pub, gost2012Digest(message), sig)
}

// SelfVerifyDNSKEY verifies that a zone's DNSKEY RRset is self-signed by a
// usable zone key in the RRset (ZONE set, REVOKE clear).
func (c *CryptoValidator) SelfVerifyDNSKEY(dnskeys []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) error {
	return c.verifyDNSKEYSetWithBudget(dnskeys, dnskeys, dnskeyRRSIGs, newWorkBudget())
}

// VerifyDNSKEYWithTrusted verifies that a zone's full DNSKEY RRset is signed
// by at least one key in trusted (e.g. root trust anchors or parent-DS-matched
// KSKs) per RFC 4035 §5.2.
func (c *CryptoValidator) VerifyDNSKEYWithTrusted(dnskeys, trusted []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) error {
	return c.verifyDNSKEYSetWithBudget(dnskeys, trusted, dnskeyRRSIGs, newWorkBudget())
}

func (c *CryptoValidator) verifyDNSKEYSetWithBudget(dnskeys, trusted []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG, budget *workBudget) error {
	if len(dnskeys) == 0 || len(trusted) == 0 {
		return ErrNoDNSKEY
	}
	if len(dnskeyRRSIGs) == 0 {
		return ErrNoRRSIG
	}

	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}

	trustedTags := KeyTags(trusted)
	var lastErr error
	for _, rrsig := range dnskeyRRSIGs {
		if rrsig == nil || isWildcardExpansion(rrsig) {
			continue
		}
		for i, key := range trusted {
			if !isUsableZoneKey(key) || trustedTags[i] != rrsig.KeyTag || key.Algorithm != rrsig.Algorithm {
				continue
			}
			if err := budget.spendCrypto(); err != nil {
				return err
			}
			if err := c.VerifyRRset(rrset, rrsig, key); err == nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: verified zone DNSKEY RRset (key_tag=%d)", trustedTags[i])
				}
				return nil
			} else {
				lastErr = err
			}
		}
	}

	if errors.Is(lastErr, ErrSignatureExpired) || errors.Is(lastErr, ErrSignatureNotYet) ||
		errors.Is(lastErr, ErrUnsupportedAlgorithm) || errors.Is(lastErr, ErrLimitExceeded) {
		return lastErr
	}
	return fmt.Errorf("%w: DNSKEY signature verification failed", ErrBogusSignature)
}

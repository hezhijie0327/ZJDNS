// The validator's algorithm registry: which DNSSEC signature algorithms, DS
// digest algorithms and NSEC3 hash algorithms it verifies, and where each
// delegated signature algorithm's verifier lives.
//
// Adding a signature algorithm miekg/dns cannot verify itself:
//   - put its verifier in algo_<name>.go as verify<Name>(k, message, sig);
//   - list the algorithm in delegatedVerified and route it in verifyDelegated.
//
// A new DS digest type is listed in isSupportedDSDigest and computed in
// dsDigest (crypto_ds.go). Everything else — the RFC 6975 DAU/DHU/N3U lists,
// the EDE classification, the supported-DS filter — follows from these
// predicates.

package dnssec

import (
	"zjdns/edns"

	"codeberg.org/miekg/dns"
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

// isSupportedDS reports whether this validator supports both the digest type
// and the DNSKEY algorithm referenced by ds (RFC 4035 §5.2), with the RFC
// 9905 §2 exception: DS records naming an RSASHA1-family key (algorithms
// 5/7) MUST be treated as insecure — a DS with such an Algorithm field is
// never a trust link, although RRSIGs of those algorithms still validate
// (isVerifiedAlgorithm stays true for them).
func isSupportedDS(ds *dns.DS) bool {
	if ds == nil {
		return false
	}
	if ds.Algorithm == dns.RSASHA1 || ds.Algorithm == dns.RSASHA1NSEC3SHA1 {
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

// delegatedVerified reports whether SignOption.VerifyFunc verifies the
// algorithm (see verifyDelegated); combined with nativelyVerified it fixes
// the EDE classification of every DNSSEC algorithm number.
func delegatedVerified(alg uint8) bool {
	switch alg {
	case dns.SM2SM3, dns.ED448, dns.ECCGOST12, algMTLMLDSA44:
		return true
	}
	return false
}

// verifyDelegated routes the algorithms miekg/dns cannot verify natively to
// their validators: SM2SM3 (RFC 9563, via gmsm), ED448 (RFC 8080, via
// circl — the library's own VerifyFunc documentation sketches exactly this
// hook for Ed448), ECC-GOST12 (RFC 9558, via go-gostcrypto) and ML-DSA-MTL
// (algorithm 19, draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 — the Merkle-tree
// ladder wrapper over ML-DSA-44, via stdlib crypto/mldsa; the fork's
// RRSIG.Verify default branch hands any unknown algorithm to VerifyFunc).
// Every other algorithm returns false and surfaces as EDE 1 (Unsupported
// DNSKEY Algorithm).
func verifyDelegated(k *dns.DNSKEY, message, sig []byte) bool {
	switch k.Algorithm {
	case dns.SM2SM3:
		return verifySM2SM3(k, message, sig)
	case dns.ED448:
		return verifyED448(k, message, sig)
	case dns.ECCGOST12:
		return verifyGOST2012(k, message, sig)
	case algMTLMLDSA44:
		return verifyMTLMLDSA44(k, message, sig)
	}
	return false
}

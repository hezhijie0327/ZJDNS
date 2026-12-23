// SM2SM3 (RFC 9563, algorithm 17): SM2-with-SM3 RRSIG verification, delegated
// from verifyDelegated (algo.go).

package dnssec

import (
	"encoding/asn1"
	"encoding/base64"
	"math/big"

	"codeberg.org/miekg/dns"
	"github.com/emmansun/gmsm/sm2"
)

// sm2SigASN1 is the ASN.1 SEQUENCE{r, s} signature form gmsm verifies; the
// DNSSEC wire form is the fixed-width "r | s" concatenation (RFC 9563 §4.2).
type sm2SigASN1 struct {
	R, S *big.Int
}

// RFC 9563 §4 fixed sizes: the DNSKEY public key is "x | y" and the RRSIG
// signature "r | s", each half exactly 32 octets, plus the SEC 1 §2.3.3
// uncompressed-point prefix gmsm's parser expects.
const (
	sm2PublicKeyLen  = 64
	sm2SignatureLen  = 64
	sec1Uncompressed = 4
)

// verifySM2SM3 verifies an RFC 9563 (algorithm 17) RRSIG: the standard
// GM/T 0003.2 §6 SM2 signature with the default user ID over the DNSSEC
// signed data.  The DNSKEY carries the bare "x | y" point (§4.1) and the
// RRSIG the fixed-width "r | s" (§4.2); gmsm parses the SEC 1 prefixed
// point and verifies the ASN.1 DER form, so both are converted here.
//
// The RFC 9563 §6 example zone is internally inconsistent (private key does
// not match the DNSKEY, the DS key tag disagrees, one RRSIG is truncated),
// so the regression coverage in algo_sm2sm3_test.go is roundtrip-based.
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

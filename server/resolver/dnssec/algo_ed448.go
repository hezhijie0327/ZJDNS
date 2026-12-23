// Ed448 (RFC 8080, algorithm 16): PureEdDSA RRSIG verification, delegated
// from verifyDelegated (algo.go).

package dnssec

import (
	"encoding/base64"

	"codeberg.org/miekg/dns"
	"github.com/cloudflare/circl/sign/ed448"
)

// RFC 8080 §3 fixed sizes: the Ed448 DNSKEY public key and RRSIG signature
// are the raw 57- and 114-octet wire blobs.
const (
	ed448PublicKeyLen = 57
	ed448SignatureLen = 114
)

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

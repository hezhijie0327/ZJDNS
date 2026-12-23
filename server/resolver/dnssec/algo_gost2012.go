// ECC-GOST12 (RFC 9558, algorithm 23): GOST R 34.10-2012 RRSIG verification
// over the GOST R 34.11-2012 digest, delegated from verifyDelegated (algo.go).

package dnssec

import (
	"encoding/base64"
	"fmt"
	"slices"

	"codeberg.org/miekg/dns"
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

// gost2012Curve is the RFC 9558 parameter set, resolved once — the library
// mints a fresh curve per CurveByOID call.
var gost2012Curve = mustGOST2012Curve()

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

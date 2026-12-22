package cms

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/emmansun/gmsm/sm2"
	gmsm3 "github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/smx509"
)

// The SM2 side of a message: the SM3 digest and the SM2-1 signature that
// GB/T 35275-2026 Table 3 name, and the chain an SM2 certificate is validated
// through.  The signature value is an SM2Signature — the DER SEQUENCE of R
// and S (GB/T 35276-2017 §7.3) — over Z_A ‖ M under the default user ID
// (§9.4, §10): the form gmsm computes and verifies.

var (
	oidSM3    = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401}    // SM3 (GB/T 33560)
	oidSM3Len = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401, 1} // SM3 with a 256-bit output, the identifier GB/T 35275-2026 Appendix A.1 uses
	oidSM2    = asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 301, 1} // SM2-1, the signature algorithm (GB/T 33560)
)

// sm3Sum is the SM3 digest of data (GB/T 32905).
func sm3Sum(data []byte) []byte {
	sum := gmsm3.Sum(data)
	return sum[:]
}

// verifySM2 checks signature over message under pub.
func verifySM2(pub crypto.PublicKey, message, signature []byte) error {
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || !sm2.IsSM2PublicKey(key) {
		return errWrongKeyType
	}
	if !sm2.VerifyASN1WithSM2(key, nil, message, signature) {
		return errors.New("sm2 verification failed")
	}
	return nil
}

// verifySM2Chain validates the signer's SM2 certificate the way the
// standard library path does — the message's other certificates as
// intermediates, the caller's SM2 anchors as roots, at the signing time —
// through gmsm's smx509, the parser that reads GB/T 20518.
func (c *certificate) verifySM2Chain(roots *smx509.CertPool, set *certificateSet, now time.Time) error {
	if roots == nil {
		return errors.New("a nil SM2 roots pool trusts nobody")
	}
	intermediates := smx509.NewCertPool()
	for _, cert := range set.certs {
		if cert != c {
			intermediates.AddCert(cert.gm)
		}
	}
	if _, err := c.gm.Verify(smx509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []smx509.ExtKeyUsage{smx509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("validating the signer's SM2 certificate: %w", err)
	}
	return nil
}

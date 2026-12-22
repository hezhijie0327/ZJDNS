package cms

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// The signer keys the standard library's X.509 parser does not load.  It
// parses a certificate whose SubjectPublicKeyInfo names Ed448 or SLH-DSA to
// the end — PublicKey nil, PublicKeyAlgorithm unknown — so the certificate
// still takes part in the chain validation; only the key itself is read
// here, straight out of RawSubjectPublicKeyInfo, and handed to circl.

// subjectPublicKeyInfo is RFC 5280 §4.1.2.7.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// rawKey is a certificate's public key algorithm and key octets.
func rawKey(cert *x509.Certificate) (*pkix.AlgorithmIdentifier, []byte, error) {
	var info subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &info); err != nil {
		return nil, nil, fmt.Errorf("parsing the subjectPublicKeyInfo: %w", err)
	}
	return &info.Algorithm, info.PublicKey.RightAlign(), nil
}

// ed448Key is the signer's Ed448 key: id-Ed448, no parameters, 57 octets
// (RFC 8410 §3).
func ed448Key(cert *x509.Certificate) (ed448.PublicKey, error) {
	alg, key, err := rawKey(cert)
	if err != nil {
		return nil, err
	}
	if !alg.Algorithm.Equal(oidEd448) || len(alg.Parameters.FullBytes) != 0 || len(key) != ed448.PublicKeySize {
		return nil, errWrongKeyType
	}
	return ed448.PublicKey(key), nil
}

// slhdsaKey is the signer's SLH-DSA key for the set the signature names —
// the same set in the key's identifier, no parameters (RFC 9814 §3).
func slhdsaKey(cert *x509.Certificate, set *slhDSA) (*slhdsa.PublicKey, error) {
	alg, key, err := rawKey(cert)
	if err != nil {
		return nil, err
	}
	if !alg.Algorithm.Equal(set.oid) || len(alg.Parameters.FullBytes) != 0 ||
		len(key) != set.id.Scheme().PublicKeySize() {
		return nil, errWrongKeyType
	}
	pub := &slhdsa.PublicKey{ID: set.id}
	if err := pub.UnmarshalBinary(key); err != nil {
		return nil, fmt.Errorf("parsing the slh-dsa public key: %w", err)
	}
	return pub, nil
}

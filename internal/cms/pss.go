package cms

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// pssParams is RSASSA-PSS-params (RFC 8017 Appendix A.2.3).  Every field is
// OPTIONAL with a DEFAULT, so an absent one is a zero RawValue.  Go's
// decoder takes neither a pointer nor an AlgorithmIdentifier under an
// implicit tag, so each field stays as transmitted and profile reads it.
type pssParams struct {
	HashAlgorithm    asn1.RawValue `asn1:"implicit,optional,tag:0"`
	MaskGenAlgorithm asn1.RawValue `asn1:"implicit,optional,tag:1"`
	SaltLength       asn1.RawValue `asn1:"implicit,optional,tag:2"`
	TrailerField     asn1.RawValue `asn1:"implicit,optional,tag:3"`
}

// pssProfile is RSASSA-PSS-params with every DEFAULT filled in (RFC 8017
// Appendix A.2.3).  A digest that is not one of ours reads as 0: SHA-1 is
// the default for both the hash and the mask generation, and it is never a
// digest here.
type pssProfile struct {
	hash    digestKind
	mgf     digestKind
	salt    int
	trailer int
}

// RSASSA-PSS defaults of RFC 8017 Appendix A.2.3 and the one trailer field
// RFC 4056 admits.
const (
	pssDefaultSaltBytes = 20
	pssTrailerField1    = 1
)

// parsePSSParams reads RSASSA-PSS-params out of an id-RSASSA-PSS
// AlgorithmIdentifier, where the parameters MUST be present (RFC 4056
// §2.2).
func parsePSSParams(params asn1.RawValue) (*pssParams, error) {
	var p pssParams
	if _, err := asn1.Unmarshal(params.FullBytes, &p); err != nil {
		return nil, fmt.Errorf("id-RSASSA-PSS without RSASSA-PSS-params (RFC 4056 §2.2): %w", err)
	}
	return &p, nil
}

// profile reads the parameters with their defaults in place.
func (p *pssParams) profile() (pssProfile, error) {
	prof := pssProfile{salt: pssDefaultSaltBytes, trailer: pssTrailerField1}
	if len(p.HashAlgorithm.FullBytes) > 0 {
		var alg pkix.AlgorithmIdentifier
		if err := decodePSSField(p.HashAlgorithm, &alg); err != nil {
			return prof, err
		}
		prof.hash, _ = digestOf(&alg)
	}
	if len(p.MaskGenAlgorithm.FullBytes) > 0 {
		var alg, hashAlg pkix.AlgorithmIdentifier
		if err := decodePSSField(p.MaskGenAlgorithm, &alg); err != nil {
			return prof, err
		}
		if !alg.Algorithm.Equal(oidMGF1) {
			return prof, errors.New("rsassa-pss maskGenAlgorithm must be mgf1 (RFC 4056 §2.2)")
		}
		if _, err := asn1.Unmarshal(alg.Parameters.FullBytes, &hashAlg); err != nil {
			return prof, fmt.Errorf("parsing the mgf1 hash of RSASSA-PSS-params: %w", err)
		}
		prof.mgf, _ = digestOf(&hashAlg)
	}
	if len(p.TrailerField.FullBytes) > 0 {
		if err := decodePSSField(p.TrailerField, &prof.trailer); err != nil {
			return prof, err
		}
	}
	if len(p.SaltLength.FullBytes) > 0 {
		if err := decodePSSField(p.SaltLength, &prof.salt); err != nil {
			return prof, err
		}
	}
	return prof, nil
}

// bind settles the signature's parameters against its digestAlgorithm and
// returns the salt length the signature verifies under: the hash is that
// digest, MGF1 runs over it, and the trailer field is the one RFC 4056
// admits (§3).  The defaults — SHA-1, MGF1 over SHA-1 — are no digest here,
// so an omitted hashAlgorithm or maskGenAlgorithm never binds.
func (p *pssParams) bind(d digestKind) (int, error) {
	if _, ok := d.hash(); !ok {
		return 0, fmt.Errorf("rsassa-pss over %s is not supported", d)
	}
	prof, err := p.profile()
	if err != nil {
		return 0, err
	}
	switch {
	case prof.hash != d:
		return 0, fmt.Errorf("rsassa-pss hashAlgorithm is not the digestAlgorithm %s (RFC 4056 §3)", d)
	case prof.mgf != d:
		return 0, fmt.Errorf("rsassa-pss mgf1 must run over the digestAlgorithm %s (RFC 4056 §3)", d)
	case prof.trailer != pssTrailerField1:
		return 0, errors.New("rsassa-pss trailerField must be 1 (RFC 4056 §3)")
	case prof.salt < 0:
		return 0, errors.New("rsassa-pss with a negative saltLength")
	}
	return prof.salt, nil
}

// matchesKey applies the four comparisons RFC 4056 §3 makes when the
// signer's subject public key is itself id-RSASSA-PSS with its parameters
// present: the same hash algorithm, the same mask generation, a signature
// salt at least as long as the key's, and the same trailer field.
func (p *pssParams) matchesKey(key *pssParams) error {
	sig, err := p.profile()
	if err != nil {
		return err
	}
	cert, err := key.profile()
	if err != nil {
		return fmt.Errorf("the signer's rsassa-pss key parameters: %w", err)
	}
	switch {
	case sig.hash != cert.hash:
		return errors.New("rsassa-pss hashAlgorithm is not the signer key's (RFC 4056 §3)")
	case sig.mgf != cert.mgf:
		return errors.New("rsassa-pss maskGenAlgorithm is not the signer key's (RFC 4056 §3)")
	case sig.salt < cert.salt:
		return errors.New("rsassa-pss saltLength is shorter than the signer key's (RFC 4056 §3)")
	case sig.trailer != cert.trailer:
		return errors.New("rsassa-pss trailerField is not the signer key's (RFC 4056 §3)")
	}
	return nil
}

// hasNoSalt reports whether an RSASSA-PSS signature's encoded message
// carries an empty salt.  rsa.VerifyPSS reads a salt length of 0 as "any"
// (rsa.PSSSaltLengthAuto), while RSASSA-PSS verification takes the length
// from the parameters (RFC 8017 §8.1.2); so for 0 the encoded message is
// read for it — steps 4 to 8 of EMSA-PSS-VERIFY with sLen = 0: DB, unmasked
// and with its leading bits cleared, is nothing but a final 0x01.  The
// signature has verified by then, so its length and its trailer are known.
func hasNoSalt(pub *rsa.PublicKey, h crypto.Hash, sig []byte) bool {
	k := pub.Size()
	hLen := h.New().Size()
	if k < hLen+2 {
		return false
	}
	em := new(big.Int).SetBytes(sig)
	em.Exp(em, big.NewInt(int64(pub.E)), pub.N)
	buf := make([]byte, k)
	em.FillBytes(buf)
	db := slices.Clone(buf[:k-hLen-1])
	mask := mgf1(buf[k-hLen-1:k-1], len(db), h)
	for i := range db {
		db[i] ^= mask[i]
	}
	db[0] &= byte(0xff) >> (8*k - (pub.N.BitLen() - 1))
	for _, b := range db[:len(db)-1] {
		if b != 0 {
			return false
		}
	}
	return db[len(db)-1] == 0x01
}

// mgf1 is MGF1 (RFC 8017 Appendix B.2.1) over hash.
func mgf1(seed []byte, length int, h crypto.Hash) []byte {
	mask := make([]byte, 0, length+h.New().Size())
	var counter [4]byte
	for i := 0; len(mask) < length; i++ {
		binary.BigEndian.PutUint32(counter[:], uint32(i)) //nolint:gosec // the loop runs length/hash-size times
		d := h.New()
		_, _ = d.Write(seed)
		_, _ = d.Write(counter[:])
		mask = append(mask, d.Sum(nil)...)
	}
	return mask[:length]
}

// decodePSSField decodes one [n] field of RSASSA-PSS-params into v.  Signers
// write the two AlgorithmIdentifier fields around the SEQUENCE (a0 0f 30 0d
// ...) and the INTEGER ones under their own tag (82 01 20); a strictly
// EXPLICIT-TAGS encoding wraps the INTEGER too (a2 03 02 01 20).  A
// constructed field therefore holds the value's TLV and a primitive one the
// INTEGER's content, which gets its tag back.
func decodePSSField(field asn1.RawValue, v any) error {
	der := tlv(asn1.TagInteger, field.Bytes)
	if field.IsCompound {
		der = field.Bytes
	}
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return fmt.Errorf("parsing RSASSA-PSS-params: %w", err)
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes in a field of RSASSA-PSS-params")
	}
	return nil
}

// tlv is one TLV with a minimally encoded length around content.
func tlv(tag byte, content []byte) []byte {
	n := len(content)
	var head []byte
	switch {
	case n < 0x80:
		head = []byte{tag, byte(n)}
	case n < 0x100:
		head = []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		head = []byte{tag, 0x82, byte(n>>8) & 0xff, byte(n & 0xff)}
	case n < 0x1000000:
		head = []byte{tag, 0x83, byte(n>>16) & 0xff, byte(n>>8) & 0xff, byte(n & 0xff)} //nolint:gosec // the case bounds n, so every octet is in range
	default:
		head = []byte{tag, 0x84, byte(n>>24) & 0xff, byte(n>>16) & 0xff, byte(n>>8) & 0xff, byte(n & 0xff)} //nolint:gosec // the case bounds n, so every octet is in range
	}
	return append(head, content...)
}

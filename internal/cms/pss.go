package cms

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// pssParams is RSASSA-PSS-params (RFC 8017 Appendix A.2.3).  Every field is
// OPTIONAL with a DEFAULT, so an absent one is a zero RawValue.  Go's
// decoder takes neither a pointer nor an AlgorithmIdentifier under an
// implicit tag, so each field stays as transmitted and bind reads it.
type pssParams struct {
	HashAlgorithm    asn1.RawValue `asn1:"implicit,optional,tag:0"`
	MaskGenAlgorithm asn1.RawValue `asn1:"implicit,optional,tag:1"`
	SaltLength       asn1.RawValue `asn1:"implicit,optional,tag:2"`
	TrailerField     asn1.RawValue `asn1:"implicit,optional,tag:3"`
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

// bind returns the salt length the signature verifies under, with digest
// fixed as the hash: hashAlgorithm MUST be the digest of the signed
// attributes, MGF1 runs over the same hash, and the trailer field is the
// default (RFC 4056 §3).  The defaults are SHA-1 and MGF1 over SHA-1
// (RFC 8017 Appendix A.2.3), which no digest here is, so an omitted
// hashAlgorithm or maskGenAlgorithm never binds.
func (p *pssParams) bind(d digestKind) (int, error) {
	_, ok := d.hash()
	if !ok {
		return 0, fmt.Errorf("rsassa-pss over %s is not supported", d)
	}
	var hashAlg, mgfAlg, mgfHash pkix.AlgorithmIdentifier
	if len(p.HashAlgorithm.FullBytes) == 0 {
		return 0, errors.New("rsassa-pss without a hashAlgorithm (RFC 4056 §3)")
	}
	if err := decodePSSField(p.HashAlgorithm, &hashAlg); err != nil {
		return 0, err
	}
	if hash, err := digestOf(&hashAlg); err != nil || hash != d {
		return 0, fmt.Errorf("rsassa-pss hashAlgorithm is not the digestAlgorithm %s (RFC 4056 §3)", d)
	}
	if len(p.MaskGenAlgorithm.FullBytes) == 0 {
		return 0, errors.New("rsassa-pss without a maskGenAlgorithm (RFC 4056 §2.2)")
	}
	if err := decodePSSField(p.MaskGenAlgorithm, &mgfAlg); err != nil {
		return 0, err
	}
	if !mgfAlg.Algorithm.Equal(oidMGF1) {
		return 0, errors.New("rsassa-pss maskGenAlgorithm must be mgf1 (RFC 4056 §2.2)")
	}
	if _, err := asn1.Unmarshal(mgfAlg.Parameters.FullBytes, &mgfHash); err != nil {
		return 0, fmt.Errorf("parsing the mgf1 hash of RSASSA-PSS-params: %w", err)
	}
	if hash, err := digestOf(&mgfHash); err != nil || hash != d {
		return 0, fmt.Errorf("rsassa-pss mgf1 must run over the digestAlgorithm %s (RFC 4056 §3)", d)
	}
	if len(p.TrailerField.FullBytes) > 0 {
		var trailer int
		if err := decodePSSField(p.TrailerField, &trailer); err != nil {
			return 0, err
		}
		if trailer != pssTrailerField1 {
			return 0, errors.New("rsassa-pss trailerField must be 1 (RFC 4056 §3)")
		}
	}
	salt := pssDefaultSaltBytes
	if len(p.SaltLength.FullBytes) > 0 {
		if err := decodePSSField(p.SaltLength, &salt); err != nil {
			return 0, err
		}
	}
	if salt < 0 {
		return 0, errors.New("rsassa-pss with a negative saltLength")
	}
	return salt, nil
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

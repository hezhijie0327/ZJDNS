package cms

import (
	"bytes"
	"crypto/subtle"
	"encoding/asn1"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// The signed attributes of a SignerInfo (RFC 5652 §5.3, §11.1–§11.3).

// attribute is RFC 5652 §11.1: a type and its SET OF values, kept as
// transmitted so the signed encoding can be reproduced byte for byte.
type attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

// signedAttributes is a SignedAttributes value (RFC 5652 §5.3).
type signedAttributes []attribute

// utcTimePivotalYear is where RFC 5652 §11.3 splits the centuries.
const utcTimePivotalYear = 50

var (
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
)

// decodeSignedAttrs decodes the signedAttrs field of a SignerInfo and
// enforces that it is DER (RFC 5652 §5.3): the bytes as transmitted must
// equal the canonical encoding of what they decode to, which is also what
// the signature is over (§5.4).
func decodeSignedAttrs(field asn1.RawValue) (signedAttributes, error) {
	if !field.IsCompound {
		return nil, errors.New("signedAttrs is not a SET OF under its [0] tag (RFC 5652 §5.3)")
	}
	var attrs signedAttributes
	rest := field.Bytes
	for len(rest) > 0 {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return nil, fmt.Errorf("parsing the signed attributes: %w", err)
		}
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			return nil, errors.New("a signed attribute is not an Attribute (RFC 5652 §11.1)")
		}
		var attr attribute
		if _, err = asn1.Unmarshal(raw.FullBytes, &attr); err != nil {
			return nil, fmt.Errorf("parsing the signed attributes: %w", err)
		}
		if attr.Value.Class != asn1.ClassUniversal || attr.Value.Tag != asn1.TagSet || !attr.Value.IsCompound {
			return nil, errors.New("an attribute's values are not a SET (RFC 5652 §11.1)")
		}
		attrs = append(attrs, attr)
	}
	if len(attrs) == 0 {
		return nil, errors.New("signedAttrs is empty (RFC 5652 §5.3: SET SIZE (1..MAX))")
	}
	encoding, err := attrs.encoding()
	if err != nil {
		return nil, err
	}
	// The field is that SET OF under an IMPLICIT [0] tag: everything but the
	// tag byte has to be identical.
	if !bytes.Equal(field.FullBytes[1:], encoding[1:]) {
		return nil, errors.New("signedAttrs is not DER encoded (RFC 5652 §5.3)")
	}
	return attrs, nil
}

// encoding is the DER encoding of the SignedAttributes value: a SET OF
// Attribute, which DER orders by encoding — the bytes the signature is
// over (RFC 5652 §5.4).
func (attrs signedAttributes) encoding() ([]byte, error) {
	var wrapper struct {
		Set signedAttributes `asn1:"set"`
	}
	wrapper.Set = attrs
	der, err := asn1.Marshal(wrapper)
	if err != nil {
		return nil, fmt.Errorf("encoding the signed attributes: %w", err)
	}
	var set asn1.RawValue
	if _, err = asn1.Unmarshal(der, &set); err != nil {
		return nil, fmt.Errorf("encoding the signed attributes: %w", err)
	}
	return set.Bytes, nil
}

// checkDigest enforces the attributes every SignedAttributes value
// carries: one single-valued message-digest equal to the digest recomputed
// over the content (RFC 5652 §5.4, §5.6, §11.1, §11.2), and — unless
// contentTypeOptional — one content-type naming the eContentType.  GB/T
// 35275-2026 §8 asks for the message-digest alone; a content-type there is
// verified when present.
func (attrs signedAttributes) checkDigest(digest digestKind, content []byte, eContentType asn1.ObjectIdentifier, contentTypeOptional bool) error {
	var contentTypes, messageDigests int
	for i := range attrs {
		attr := &attrs[i]
		isContentType := attr.Type.Equal(oidContentType)
		if !isContentType && !attr.Type.Equal(oidMessageDigest) {
			continue
		}
		value, err := attr.singleValue()
		if err != nil {
			return fmt.Errorf("%s attribute: %w", attr.Type, err)
		}
		if isContentType {
			contentTypes++
			var named asn1.ObjectIdentifier
			if _, err = asn1.Unmarshal(value.FullBytes, &named); err != nil || !named.Equal(eContentType) {
				return errors.New("the content-type attribute does not name the eContentType (RFC 5652 §5.6)")
			}
			continue
		}
		messageDigests++
		if value.Class != asn1.ClassUniversal || value.Tag != asn1.TagOctetString || value.IsCompound {
			return errors.New("the message-digest attribute is not an OCTET STRING (RFC 5652 §11.2)")
		}
		if subtle.ConstantTimeCompare(value.Bytes, digest.sum(content)) != 1 {
			return errors.New("the message-digest attribute does not match the content (RFC 5652 §5.6)")
		}
	}
	if messageDigests != 1 || contentTypes > 1 || (contentTypes == 0 && !contentTypeOptional) {
		return fmt.Errorf("signed attributes carry %d content-type and %d message-digest attributes, one each (RFC 5652 §5.4)",
			contentTypes, messageDigests)
	}
	return nil
}

// signingTime is the signing-time attribute (RFC 5652 §11.3): a single
// value and never two instances; ok is false when the signer left it out.
func (attrs signedAttributes) signingTime() (time.Time, bool, error) {
	var stamp time.Time
	found := false
	for i := range attrs {
		if !attrs[i].Type.Equal(oidSigningTime) {
			continue
		}
		if found {
			return time.Time{}, false, errors.New("two signing-time attributes (RFC 5652 §11.3)")
		}
		value, err := attrs[i].singleValue()
		if err != nil {
			return time.Time{}, false, fmt.Errorf("signing-time attribute: %w", err)
		}
		if stamp, err = parseTime(value); err != nil {
			return time.Time{}, false, fmt.Errorf("signing-time attribute: %w", err)
		}
		found = true
	}
	return stamp, found, nil
}

// singleValue is the one value of a single-valued attribute: its SET OF
// holds exactly one value, returned whole.
func (a *attribute) singleValue() (asn1.RawValue, error) {
	var value asn1.RawValue
	rest, err := asn1.Unmarshal(a.Value.Bytes, &value)
	if err != nil || len(rest) != 0 {
		return asn1.RawValue{}, errors.New("the attribute does not hold exactly one value")
	}
	return value, nil
}

// parseTime decodes the Time of RFC 5652 §11.3: UTCTime or GeneralizedTime,
// UTC, with seconds.  A UTCTime year is read with the rule the section
// fixes — 50 to 99 are 19xx, 00 to 49 are 20xx — which is not how Go reads
// a two-digit year.
func parseTime(raw asn1.RawValue) (time.Time, error) {
	universal := raw.Class == asn1.ClassUniversal
	text := string(raw.Bytes)
	switch {
	case universal && raw.Tag == asn1.TagUTCTime && len(text) == len("YYMMDDHHMMSSZ"):
		year, err := strconv.Atoi(text[:2])
		if err != nil {
			return time.Time{}, fmt.Errorf("malformed UTCTime %q", text)
		}
		century := "20"
		if year >= utcTimePivotalYear {
			century = "19"
		}
		text = century + text
	case universal && raw.Tag == asn1.TagGeneralizedTime && len(text) == len("YYYYMMDDHHMMSSZ"):
	default:
		return time.Time{}, fmt.Errorf("neither a UTCTime nor a GeneralizedTime with seconds: %q", text)
	}
	stamp, err := time.Parse("20060102150405Z", text)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing the time %q: %w", text, err)
	}
	return stamp, nil
}

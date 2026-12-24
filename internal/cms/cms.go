// Package cms verifies CMS signed-data (RFC 5652 §5) and the signedData of
// the SM2 encryption-and-signature message format (GB/T 35275-2026 §8) —
// verify-only, detached signatures over externally supplied content, DER
// only.
//
// CMS is PKCS #7's (RFC 2315) successor on the same object identifiers, and
// the one caller's file is an OpenSSL CMS product.  Nothing here signs,
// decrypts, or reads any content type but signed-data.  Every value decodes
// into a fixed Go type, so the parse descends the type's shape rather than
// the input's nesting, and an indefinite-length encoding is the decoder's
// own error, never something to convert first.  Signature algorithms
// outside the set in algorithms.go are refused by name.
package cms

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/emmansun/gmsm/smx509"
)

// contentInfo is RFC 5652 §5.2: contentType names what the content holds,
// and only signedData is read.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// signedData is RFC 5652 §5.1.  digestAlgorithms is the signers' digests
// listed for the recipient's benefit and is informational: each SignerInfo
// carries the digest it really used.
type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapsulatedContentInfo
	Certificates     []asn1.RawValue `asn1:"implicit,optional,tag:0"`
	CRLs             []asn1.RawValue `asn1:"implicit,optional,tag:1"`
	SignerInfos      []signerInfo    `asn1:"set"`
}

// encapsulatedContentInfo is RFC 5652 §5.2: an absent eContent is the
// detached signature, the content travels beside the structure.
type encapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// signerInfo is RFC 5652 §5.3.  sid is whichever SignerIdentifier the
// signer chose, and signedAttrs keeps its IMPLICIT [0] tag as transmitted:
// the signature is over exactly those bytes under a SET OF tag.
type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"implicit,optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"implicit,optional,tag:1"`
}

// issuerAndSerialNumber is the first SignerIdentifier alternative (RFC 5652
// §5.3).
type issuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// Options are the trust anchors a signer's certificate chains to: Roots,
// the certificates the standard library parses, and SM2Roots, the GB/T 20518
// certificates whose key the standard library cannot read — those chain
// through gmsm's smx509 instead.
type Options struct {
	Roots    *x509.CertPool
	SM2Roots *smx509.CertPool
}

// dialect is the signed-data a content type names; the two share every
// field of the structure and differ in their version rules and in what the
// certificate set may hold.
type dialect uint8

// certificateSet is the certificates field, read once: the X.509
// certificates, and which of the other CertificateChoices (RFC 5652
// §10.2.2) the set carries — the version rule of §5.1 turns on them.
type certificateSet struct {
	certs    []*certificate
	extended bool
	v1Attr   bool
	v2Attr   bool
	other    bool
}

// certificate is one X.509 certificate of the set in two parsers' views.  gm
// is always there; std is nil when the standard library cannot read the
// certificate — an SM2 key sits on a curve it does not know — in which case
// only an SM2 signature has a chain to validate under it (verifySM2Chain).
type certificate struct {
	std    *x509.Certificate
	stdErr error
	gm     *smx509.Certificate
}

const (
	dialectCMS     dialect = iota + 1 // id-signedData (RFC 5652 §5.1)
	dialectGB35275                    // the SM2 signedData (GB/T 35275-2026 §8)
)

// CMSVersion values signed-data and its SignerInfos carry (RFC 5652 §10.2.5).
const (
	cmsV1 = 1
	cmsV3 = 3
	cmsV4 = 4
	cmsV5 = 5
)

// GB/T 35275-2026 versions: signedData is 1 (Table 2) and a SignerInfo is 2
// (Table 3); the 2017 edition wrote 1 there, and its messages are still read.
const (
	gbV1 = 1
	gbV2 = 2
)

// CertificateChoices tags (RFC 5652 §10.2.2) and the one RevocationInfoChoice
// that is not a CertificateList (§10.2.1).
const (
	certChoiceExtended = 0 // PKCS #6 extendedCertificate, obsolete
	certChoiceV1Attr   = 1 // AttributeCertificateV1, obsolete
	certChoiceV2Attr   = 2 // AttributeCertificateV2
	certChoiceOther    = 3 // OtherCertificateFormat
	crlChoiceOther     = 1
)

// sidKeyIdentifierTag is the [0] alternative of SignerIdentifier (RFC 5652 §5.3).
const sidKeyIdentifierTag = 0

var (
	oidData         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidGBSignedData = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 2, 2} // GB/T 35275-2026 Table 1
)

// VerifyDetached verifies der — a DER-encoded ContentInfo holding
// signed-data (RFC 5652 §5.1, or GB/T 35275-2026 §8 under the SM2 content
// type) — as a detached signature over content: every SignerInfo must carry
// a signature that verifies under a certificate of the message chaining to
// a trust anchor of opts at its authenticated signing time, the message's
// other certificates serving as intermediates.  The eContent must be
// absent: the signed content is the caller's, and a structure carrying its
// own would verify against that instead.  With no pool at all the message
// is refused — a nil pool would otherwise fall back to the system roots,
// and a caller that passed none meant to trust nobody.
func VerifyDetached(der, content []byte, opts Options) error {
	if opts.Roots == nil && opts.SM2Roots == nil {
		return errors.New("a nil roots pool trusts nobody")
	}
	var info contentInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil {
		return fmt.Errorf("parsing the ContentInfo: %w", err)
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes after the ContentInfo")
	}
	d := dialectCMS
	switch {
	case info.ContentType.Equal(oidSignedData):
	case info.ContentType.Equal(oidGBSignedData):
		d = dialectGB35275
	default:
		return fmt.Errorf("content type %v is not signed-data", info.ContentType)
	}
	var sd signedData
	// An EXPLICIT [0] RawValue reports the wrapper as FullBytes and the
	// wrapped value, unparsed, as Bytes.
	if rest, err = asn1.Unmarshal(info.Content.Bytes, &sd); err != nil {
		return fmt.Errorf("parsing the SignedData: %w", err)
	} else if len(rest) != 0 {
		return errors.New("trailing bytes after the SignedData")
	}
	if len(sd.EncapContentInfo.EContent.FullBytes) != 0 {
		return errors.New("the eContent is present: not a detached signature")
	}
	if len(sd.SignerInfos) == 0 {
		return errors.New("no SignerInfo to verify")
	}
	set, err := parseCertificates(sd.Certificates)
	if err != nil {
		return err
	}
	otherCRL, err := parseCRLs(sd.CRLs)
	if err != nil {
		return err
	}
	if err := sd.checkVersion(d, set, otherCRL); err != nil {
		return err
	}
	now := time.Now()
	for i := range sd.SignerInfos {
		if err = sd.SignerInfos[i].verify(opts, d, set, sd.EncapContentInfo.EContentType, content, now); err != nil {
			return fmt.Errorf("signer %d of %d: %w", i+1, len(sd.SignerInfos), err)
		}
	}
	return nil
}

// checkVersion enforces the version rule of the message's dialect.
func (sd *signedData) checkVersion(d dialect, set *certificateSet, otherCRL bool) error {
	if d == dialectGB35275 {
		return sd.checkGBVersion(set, otherCRL)
	}
	want := cmsV1
	for i := range sd.SignerInfos {
		if sd.SignerInfos[i].Version == cmsV3 {
			want = cmsV3
		}
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidData) || set.v1Attr {
		want = cmsV3
	}
	if set.v2Attr {
		want = cmsV4
	}
	if set.other || otherCRL {
		want = cmsV5
	}
	if sd.Version != want {
		return fmt.Errorf("SignedData version %d where the rule gives %d (RFC 5652 §5.1)", sd.Version, want)
	}
	return nil
}

// checkGBVersion enforces GB/T 35275-2026 §8: signedData's version is 1
// (Table 2) whatever the signers carry, and the certificate set and the crls
// hold nothing but certificates and certificate revocation lists — the
// types have no "other" choices.  A SignerInfo's version is checked with
// its SignerIdentifier (findSigner).
func (sd *signedData) checkGBVersion(set *certificateSet, otherCRL bool) error {
	if sd.Version != gbV1 {
		return fmt.Errorf("signedData version %d where GB/T 35275-2026 Table 2 gives 1", sd.Version)
	}
	if set.extended || set.v1Attr || set.v2Attr || set.other || otherCRL {
		return errors.New("the certificate set or the crls hold a value GB/T 35275-2026 §8 does not define")
	}
	return nil
}

// parseCertificates reads the certificate set (RFC 5652 §10.2.2).  The
// alternatives that are no X.509 certificate are skipped — none is a chain
// link — but noted, because the version rules count them.
func parseCertificates(raws []asn1.RawValue) (*certificateSet, error) {
	set := &certificateSet{}
	for i, raw := range raws {
		switch {
		case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence:
			gm, err := smx509.ParseCertificate(raw.FullBytes)
			if err != nil {
				return nil, fmt.Errorf("parsing certificate %d of the certificate set: %w", i+1, err)
			}
			cert := &certificate{gm: gm}
			cert.std, cert.stdErr = x509.ParseCertificate(raw.FullBytes)
			set.certs = append(set.certs, cert)
		case raw.Class == asn1.ClassContextSpecific && raw.Tag == certChoiceExtended:
			set.extended = true
		case raw.Class == asn1.ClassContextSpecific && raw.Tag == certChoiceV1Attr:
			set.v1Attr = true
		case raw.Class == asn1.ClassContextSpecific && raw.Tag == certChoiceV2Attr:
			set.v2Attr = true
		case raw.Class == asn1.ClassContextSpecific && raw.Tag == certChoiceOther:
			set.other = true
		default:
			return nil, fmt.Errorf("certificate %d of the certificate set is not a CertificateChoice (RFC 5652 §10.2.2)", i+1)
		}
	}
	return set, nil
}

// parseCRLs reports whether the crls field holds anything but an X.509
// CertificateList.  No CRL is consulted here — the chain is validated
// against the roots alone — but an "other" RevocationInfoChoice sets the
// version (RFC 5652 §10.2.1, §5.1).
func parseCRLs(raws []asn1.RawValue) (bool, error) {
	other := false
	for i, raw := range raws {
		switch {
		case raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence:
		case raw.Class == asn1.ClassContextSpecific && raw.Tag == crlChoiceOther:
			other = true
		default:
			return false, fmt.Errorf("crl %d of the crls field is not a RevocationInfoChoice (RFC 5652 §10.2.1)", i+1)
		}
	}
	return other, nil
}

// verify runs one SignerInfo to the end (RFC 5652 §5.6): the signature
// first, over the content or over the signed attributes exactly as
// transmitted — an attribute is the signer's claim, trusted only once the
// signature over it holds — then the attributes, then the signer's
// certificate, validated at the signing time the authenticated attributes
// name, or now when the signer left it out.
func (si *signerInfo) verify(opts Options, d dialect, set *certificateSet, eContentType asn1.ObjectIdentifier, content []byte, now time.Time) error {
	scheme, err := signatureSchemeFor(&si.SignatureAlgorithm)
	if err != nil {
		return err
	}
	var attrs signedAttributes
	hasAttrs := len(si.SignedAttrs.FullBytes) != 0
	if hasAttrs {
		if attrs, err = decodeSignedAttrs(si.SignedAttrs); err != nil {
			return err
		}
	}
	// Both attribute sets are SET OF values under their [n] tags, which the
	// decoder takes as they come; a primitive tag is no SET OF (RFC 5652 §5.3).
	if len(si.UnsignedAttrs.FullBytes) > 0 && !si.UnsignedAttrs.IsCompound {
		return errors.New("unsignedAttrs is not a SET OF under its [1] tag (RFC 5652 §5.3)")
	}
	if err := scheme.bind(&si.DigestAlgorithm, hasAttrs); err != nil {
		return err
	}
	message := content
	if hasAttrs {
		if message, err = attrs.encoding(); err != nil {
			return err
		}
	}
	signer, err := si.findSigner(d, set.certs)
	if err != nil {
		return err
	}
	if scheme.kind != sm2Sig && signer.std == nil {
		return fmt.Errorf("parsing the signer's certificate: %w", signer.stdErr)
	}
	if err = scheme.verify(signer, message, si.Signature); err != nil {
		return fmt.Errorf("verifying the signature: %w", err)
	}
	if hasAttrs {
		// GB/T 35275-2026 §8 asks for the message-digest attribute alone.
		if err := attrs.checkDigest(scheme.digest, content, eContentType, d == dialectGB35275); err != nil {
			return err
		}
		if stamp, ok, err := attrs.signingTime(); err != nil {
			return err
		} else if ok {
			now = stamp
		}
	}
	if scheme.kind == sm2Sig {
		return signer.verifySM2Chain(opts.SM2Roots, set, now)
	}
	// The signer's chain may travel in the message: every other certificate
	// of the set is a candidate intermediate; only the trust anchor is
	// the caller's (RFC 5652 §5.6).
	if opts.Roots == nil {
		return errors.New("a nil roots pool trusts nobody")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range set.certs {
		if cert != signer && cert.std != nil {
			intermediates.AddCert(cert.std)
		}
	}
	_, err = signer.std.Verify(x509.VerifyOptions{
		Roots:         opts.Roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return fmt.Errorf("validating the signer's certificate: %w", err)
	}
	return nil
}

// sidVersionOK reports whether the SignerIdentifier form goes with the
// SignerInfo version: RFC 5652 §5.3 pairs issuerAndSerialNumber with 1 and
// the X.509 subjectKeyIdentifier with 3; GB/T 35275-2026 §8 has
// issuerAndSerialNumber alone, at version 2 — 1 in the 2017 edition, still
// read.
func sidVersionOK(d dialect, byKeyID bool, version int) bool {
	if byKeyID {
		return d == dialectCMS && version == cmsV3
	}
	if d == dialectGB35275 {
		return version == gbV1 || version == gbV2
	}
	return version == cmsV1
}

// findSigner locates the certificate the SignerIdentifier names —
// issuerAndSerialNumber or the X.509 subjectKeyIdentifier, the two forms a
// recipient MUST support — with the version each implies.  A name two
// certificates answer to is refused: which one signed must not be the
// message's choice.
func (si *signerInfo) findSigner(d dialect, certs []*certificate) (*certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("the certificate set is empty")
	}
	byKeyID := si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == sidKeyIdentifierTag && !si.SID.IsCompound
	if !sidVersionOK(d, byKeyID, si.Version) {
		return nil, fmt.Errorf("SignerInfo version %d does not go with its SignerIdentifier (%s)", si.Version, d)
	}
	var issuer *issuerAndSerialNumber
	if !byKeyID {
		var id issuerAndSerialNumber
		if _, err := asn1.Unmarshal(si.SID.FullBytes, &id); err != nil {
			return nil, fmt.Errorf("parsing the issuerAndSerialNumber: %w", err)
		}
		issuer = &id
	}
	var found *certificate
	for _, cert := range certs {
		matches := bytes.Equal(cert.gm.SubjectKeyId, si.SID.Bytes)
		if issuer != nil {
			matches = cert.gm.SerialNumber.Cmp(issuer.SerialNumber) == 0 && bytes.Equal(cert.gm.RawIssuer, issuer.Issuer.FullBytes)
		}
		if !matches {
			continue
		}
		if found != nil && !bytes.Equal(found.gm.Raw, cert.gm.Raw) {
			return nil, errors.New("the SignerIdentifier names two certificates")
		}
		found = cert
	}
	if found == nil {
		return nil, errors.New("the SignerIdentifier names no certificate of the certificate set")
	}
	return found, nil
}

// String names the document a dialect's rules come from.
func (d dialect) String() string {
	if d == dialectGB35275 {
		return "GB/T 35275-2026 §8"
	}
	return "RFC 5652 §5.3"
}

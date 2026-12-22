package cms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strconv"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
)

// Message digest and signature algorithms of CMS signed-data.  Every family
// the standard library or a direct dependency can verify is here: RSA PKCS
// #1 v1.5 (RFC 3370 §3.2, RFC 5754 §3.2), RSASSA-PSS (RFC 4056), ECDSA
// (RFC 5753 §2.1.1), Ed25519 (RFC 8419) and ML-DSA (RFC 9882) on the
// standard library; Ed448 (RFC 8419) and SLH-DSA (RFC 9814) on circl; SM2-1
// with SM3 on gmsm (GB/T 35275-2026 Table 3).
// Anything else — SHA-1, DSA, the SHA-3 digests — is refused by name: RFC
// 5652 §5.1 asks for graceful handling of unimplemented algorithms, and a
// guess is not that.

// digestKind is a CMS message digest algorithm.
type digestKind uint8

// oidDigest pairs an algorithm identifier with the digest it names.
type oidDigest struct {
	oid    asn1.ObjectIdentifier
	digest digestKind
}

// namedSignature pairs a signature identifier with the family and the
// digest it names itself.
type namedSignature struct {
	oid    asn1.ObjectIdentifier
	kind   signatureKind
	digest digestKind
}

// mlDSA is one ML-DSA parameter set as CMS names it (RFC 9882 §2, §3.3).
type mlDSA struct {
	oid           asn1.ObjectIdentifier
	params        mldsa.Parameters
	minDigestBits int
}

// slhDSA is one SLH-DSA parameter set: its identifier, the circl id of the
// same set, and the digest CMS pairs with it (RFC 9814 §2, §4.1).
type slhDSA struct {
	oid    asn1.ObjectIdentifier
	id     slhdsa.ID
	digest digestKind
}

// signatureKind is the family behind a SignatureAlgorithmIdentifier.
type signatureKind uint8

// signatureScheme is a SignatureAlgorithmIdentifier resolved against the
// signer's digestAlgorithm: the family, the digest the signature is really
// over, and whatever else the primitive needs.
type signatureScheme struct {
	kind   signatureKind
	named  digestKind // the digest the identifier names itself; 0 when digestAlgorithm decides
	digest digestKind // set by bind; 0 when a pure scheme signs without signed attributes
	pss    *pssParams
	salt   int // RSASSA-PSS: salt length in bytes, set by bind
	mlDSA  *mlDSA
	slhDSA *slhDSA
}

// paramsPolicy is which parameters an AlgorithmIdentifier may carry.
type paramsPolicy uint8

const (
	// The SHA-2 members keep their crypto.Hash value.
	sha224 digestKind = digestKind(crypto.SHA224)
	sha256 digestKind = digestKind(crypto.SHA256)
	sha384 digestKind = digestKind(crypto.SHA384)
	sha512 digestKind = digestKind(crypto.SHA512)
	// The SHAKE digests carry the output length CMS fixes for them: 256
	// bits for bare id-shake128, 512 for id-shake256 and id-shake256-len
	// (RFC 8419 §2.3, RFC 9814 §4.1).
	shake128 digestKind = 0x80
	shake256 digestKind = 0x81
	// SM3 (GB/T 32905) has no crypto.Hash either; GB/T 35275-2026 Table 3
	// pairs it with SM2-1.
	sm3 digestKind = 0x82
)

// SHAKE output lengths, in bytes and in the bits id-shake256-len names.
const (
	shake128Bytes = 32
	shake256Bytes = 64
	shake256Bits  = 512
)

// Signature families.
const (
	rsaPKCS1v15 signatureKind = iota + 1 // rsaEncryption, shaNNNWithRSAEncryption
	rsaPSS                               // id-RSASSA-PSS
	ecdsaSig                             // ecdsa-with-SHANNN
	sm2Sig                               // SM2-1 (GB/T 35275-2026 Table 3)
	ed25519Sig                           // id-Ed25519
	ed448Sig                             // id-Ed448
	mlDSASig                             // id-ml-dsa-44, id-ml-dsa-65, id-ml-dsa-87
	slhDSASig                            // id-slh-dsa-*
)

// Parameter policies.
const (
	paramsAbsent       paramsPolicy = iota + 1 // the field MUST be omitted
	paramsNullOrAbsent                         // generated as NULL; absent or NULL accepted
)

var (
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSASSAPSS     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidEd25519       = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448         = asn1.ObjectIdentifier{1, 3, 101, 113}

	// sha2Digests are the SHA-2 message digest algorithms (RFC 5754 §2.1).
	sha2Digests = []oidDigest{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, sha224},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, sha256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, sha384},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, sha512},
	}
	// shakeDigests are the bare SHAKE message digest algorithms (RFC 8702
	// §2); id-shake256-len carries its output length in its parameters
	// instead and is resolved on its own.
	shakeDigests = []oidDigest{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 11}, shake128},
		{oidShake256, shake256},
	}
	oidShake256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 12}
	oidShake256Len = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 18}

	// namedSignatures are the signature identifiers that name their own
	// digest: RSA PKCS #1 v1.5, shaNNNWithRSAEncryption (RFC 5754 §3.2),
	// and ECDSA, ecdsa-with-SHANNN (RFC 5753 §7.1.3, the identifiers
	// themselves from RFC 5480).
	namedSignatures = []namedSignature{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 14}, rsaPKCS1v15, sha224},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, rsaPKCS1v15, sha256},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, rsaPKCS1v15, sha384},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, rsaPKCS1v15, sha512},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 1}, ecdsaSig, sha224},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, ecdsaSig, sha256},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, ecdsaSig, sha384},
		{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, ecdsaSig, sha512},
	}

	// mlDSAs are the three parameter sets.  Table 1 of RFC 9882 §3.3 wants
	// a digest of at least twice the set's security strength.
	mlDSAs = []*mlDSA{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, mldsa.MLDSA44(), 2 * 128},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, mldsa.MLDSA65(), 2 * 192},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, mldsa.MLDSA87(), 2 * 256},
	}
	// slhDSAs are the twelve parameter sets, in the order RFC 9814 §2
	// lists them, each with the digest §4.1 pairs with it.
	slhDSAs = []slhDSA{
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, slhdsa.SHA2_128s, sha256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}, slhdsa.SHA2_128f, sha256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 22}, slhdsa.SHA2_192s, sha512},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}, slhdsa.SHA2_192f, sha512},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24}, slhdsa.SHA2_256s, sha512},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 25}, slhdsa.SHA2_256f, sha512},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, slhdsa.SHAKE_128s, shake128},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 27}, slhdsa.SHAKE_128f, shake128},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 28}, slhdsa.SHAKE_192s, shake256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 29}, slhdsa.SHAKE_192f, shake256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 30}, slhdsa.SHAKE_256s, shake256},
		{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, slhdsa.SHAKE_256f, shake256},
	}

	errWrongKeyType = errors.New("the signer's public key is not of the signature algorithm's type")
)

// sum is the message digest of data.
func (d digestKind) sum(data []byte) []byte {
	switch d {
	case shake128:
		return sha3.SumSHAKE128(data, shake128Bytes)
	case shake256:
		return sha3.SumSHAKE256(data, shake256Bytes)
	case sm3:
		return sm3Sum(data)
	default:
		h := crypto.Hash(d).New()
		_, _ = h.Write(data) // hash.Hash never fails a write
		return h.Sum(nil)
	}
}

// bits is the digest's output size.
func (d digestKind) bits() int { return len(d.sum(nil)) * 8 }

// hash is the crypto.Hash behind a SHA-2 digest; SHAKE has none, which
// rules it out wherever a primitive takes a crypto.Hash.
func (d digestKind) hash() (crypto.Hash, bool) {
	if d > sha512 {
		return 0, false
	}
	return crypto.Hash(d), true
}

func (d digestKind) String() string {
	switch d {
	case sha224:
		return "sha224"
	case sha256:
		return "sha256"
	case sha384:
		return "sha384"
	case sha512:
		return "sha512"
	case shake128:
		return "shake128"
	case shake256:
		return "shake256"
	case sm3:
		return "sm3"
	}
	return "digest " + strconv.Itoa(int(d))
}

// lookupDigest finds an identifier in a table.
func lookupDigest(table []oidDigest, oid asn1.ObjectIdentifier) (digestKind, bool) {
	for _, e := range table {
		if e.oid.Equal(oid) {
			return e.digest, true
		}
	}
	return 0, false
}

// lookupNamed finds the family and digest an identifier names itself.
func lookupNamed(oid asn1.ObjectIdentifier) (namedSignature, bool) {
	for _, e := range namedSignatures {
		if e.oid.Equal(oid) {
			return e, true
		}
	}
	return namedSignature{}, false
}

// lookupMLDSA finds the parameter set an identifier names.
func lookupMLDSA(oid asn1.ObjectIdentifier) (*mlDSA, bool) {
	for _, set := range mlDSAs {
		if set.oid.Equal(oid) {
			return set, true
		}
	}
	return nil, false
}

// lookupSLHDSA finds the parameter set an identifier names.
func lookupSLHDSA(oid asn1.ObjectIdentifier) (*slhDSA, bool) {
	for i := range slhDSAs {
		if slhDSAs[i].oid.Equal(oid) {
			return &slhDSAs[i], true
		}
	}
	return nil, false
}

// checkParameters enforces an identifier's parameter policy.
func checkParameters(id *pkix.AlgorithmIdentifier, policy paramsPolicy) error {
	params := id.Parameters
	if len(params.FullBytes) == 0 {
		return nil
	}
	if policy == paramsAbsent {
		return errors.New("the algorithm parameters must be absent")
	}
	null := params.Class == asn1.ClassUniversal && params.Tag == asn1.TagNull &&
		!params.IsCompound && len(params.Bytes) == 0
	if !null {
		return errors.New("the algorithm parameters must be absent or NULL")
	}
	return nil
}

// digestOf resolves a DigestAlgorithmIdentifier.
func digestOf(id *pkix.AlgorithmIdentifier) (digestKind, error) {
	policy := paramsNullOrAbsent
	d, known := lookupDigest(sha2Digests, id.Algorithm)
	if !known {
		// The SHAKE identifiers carry their output length in the identifier,
		// so they take no parameters (RFC 8702 §2, RFC 9814 §4.1).
		policy = paramsAbsent
		d, known = lookupDigest(shakeDigests, id.Algorithm)
	}
	if known {
		if err := checkParameters(id, policy); err != nil {
			return 0, fmt.Errorf("%s: %w", id.Algorithm, err)
		}
		return d, nil
	}
	if id.Algorithm.Equal(oidShake256Len) {
		// ShakeOutputLen, in bits; CMS names 512 only (RFC 8419 §2.3).
		var bits int
		if _, err := asn1.Unmarshal(id.Parameters.FullBytes, &bits); err != nil || bits != shake256Bits {
			return 0, fmt.Errorf("%s without an output length of %d bits", oidShake256Len, shake256Bits)
		}
		return shake256, nil
	}
	if id.Algorithm.Equal(oidSM3) || id.Algorithm.Equal(oidSM3Len) {
		// Neither SM3 nor SM2-1 defines parameters (GB/T 33560); GB/T 20518-2018
		// §5.2.3.3 leaves them to the algorithm, and gmsm writes NULL, as does
		// the GB/T 35275-2026 Appendix A.1 example.
		if err := checkParameters(id, paramsNullOrAbsent); err != nil {
			return 0, fmt.Errorf("%s: %w", id.Algorithm, err)
		}
		return sm3, nil
	}
	return 0, fmt.Errorf("unsupported digest algorithm %v", id.Algorithm)
}

// signatureSchemeFor resolves a SignatureAlgorithmIdentifier.
func signatureSchemeFor(id *pkix.AlgorithmIdentifier) (*signatureScheme, error) {
	if id.Algorithm.Equal(oidRSASSAPSS) {
		pss, err := parsePSSParams(id.Parameters)
		if err != nil {
			return nil, err
		}
		return &signatureScheme{kind: rsaPSS, pss: pss}, nil
	}
	scheme := &signatureScheme{}
	policy := paramsAbsent
	named, namedOK := lookupNamed(id.Algorithm)
	switch {
	case id.Algorithm.Equal(oidRSAEncryption):
		// The one RSA identifier CMS makes mandatory: the digest is
		// digestAlgorithm's, repeated inside the DigestInfo (RFC 3370 §3.2).
		scheme.kind, policy = rsaPKCS1v15, paramsNullOrAbsent
	case id.Algorithm.Equal(oidEd25519):
		scheme.kind = ed25519Sig
	case id.Algorithm.Equal(oidSM2):
		// NULL parameters are gmsm's form; see digestOf on SM3.
		scheme.kind, policy = sm2Sig, paramsNullOrAbsent
	case id.Algorithm.Equal(oidEd448):
		scheme.kind = ed448Sig
	case namedOK:
		scheme.kind, scheme.named = named.kind, named.digest
		// NULL parameters are the ECDSA legacy form, optional to support
		// (RFC 5753 §7.1.3).
		policy = paramsNullOrAbsent
	default:
		set, mlOK := lookupMLDSA(id.Algorithm)
		params, slhOK := lookupSLHDSA(id.Algorithm)
		switch {
		case mlOK:
			scheme.kind, scheme.mlDSA = mlDSASig, set
		case slhOK:
			scheme.kind, scheme.slhDSA = slhDSASig, params
		default:
			return nil, fmt.Errorf("unsupported signature algorithm %v", id.Algorithm)
		}
	}
	if err := checkParameters(id, policy); err != nil {
		return nil, fmt.Errorf("%s: %w", id.Algorithm, err)
	}
	return scheme, nil
}

// bind settles the scheme against the signer's digestAlgorithm and fixes
// the digest the message-digest attribute and the signature are over.
// Consistency here is the RFCs' MUST: an identifier that names a digest has
// to name digestAlgorithm's (RFC 5753 §2.1.1, RFC 5754 §3.2), RSASSA-PSS
// hashes with digestAlgorithm under MGF1 over the same hash (RFC 4056
// §3), and a pure scheme is bound to the digests its RFC lists (RFC 8419
// §3.1, RFC 9882 §3.3, RFC 9814 §4.1).  Without signed attributes a pure
// scheme signs the content itself and never sees a digest; ML-DSA and
// SLH-DSA then say the identifier has no meaning, so it is not read
// (RFC 9882 §3.3, RFC 9814 §4.1), while EdDSA keeps a MUST on it (RFC 8419
// §3.2).  SM2-1 goes with SM3 whether or not there are signed attributes
// (GB/T 35275-2026 Table 3).
func (s *signatureScheme) bind(digestAlgorithm *pkix.AlgorithmIdentifier, signedAttrs bool) error {
	if !signedAttrs && s.kind >= mlDSASig {
		return nil
	}
	d, err := digestOf(digestAlgorithm)
	if err != nil {
		return err
	}
	if s.named != 0 && s.named != d {
		return fmt.Errorf("the signature algorithm names %s, the digestAlgorithm names %s", s.named, d)
	}
	switch s.kind {
	case rsaPKCS1v15, ecdsaSig:
	case rsaPSS:
		salt, err := s.pss.bind(d)
		if err != nil {
			return err
		}
		s.salt = salt
	case sm2Sig:
		if d != sm3 {
			return fmt.Errorf("SM2-1 goes with %s, not %s (GB/T 35275-2026 Table 3)", sm3, d)
		}
	case ed25519Sig:
		if d != sha512 {
			return fmt.Errorf("id-Ed25519 goes with %s, not %s (RFC 8419 §3.1)", sha512, d)
		}
	case ed448Sig:
		// id-shake256-len names the digest of signed attributes; bare
		// id-shake256, the one Ed448 computes itself (RFC 8419 §3.1, §3.2).
		want := oidShake256
		if signedAttrs {
			want = oidShake256Len
		}
		if d != shake256 || !digestAlgorithm.Algorithm.Equal(want) {
			return fmt.Errorf("id-Ed448 goes with %s, not %s (RFC 8419 §3.1)", want, digestAlgorithm.Algorithm)
		}
	case mlDSASig:
		if d.bits() < s.mlDSA.minDigestBits {
			return fmt.Errorf("%s needs a digest of at least %d bits, not %s (RFC 9882 §3.3)",
				s.mlDSA.oid, s.mlDSA.minDigestBits, d)
		}
	case slhDSASig:
		if d != s.slhDSA.digest {
			return fmt.Errorf("%s goes with %s, not %s (RFC 9814 §4.1)", s.slhDSA.oid, s.slhDSA.digest, d)
		}
	}
	s.digest = d
	return nil
}

// verify checks signature over message under the signer's key.  signer.std
// is there for every family but SM2 (signerInfo.verify).
func (s *signatureScheme) verify(signer *certificate, message, signature []byte) error {
	switch s.kind {
	case rsaPKCS1v15, rsaPSS:
		pub, keyPSS, err := rsaKey(signer)
		if err != nil {
			return err
		}
		h, _ := s.digest.hash()
		if s.kind == rsaPKCS1v15 {
			return rsa.VerifyPKCS1v15(pub, h, s.digest.sum(message), signature)
		}
		if keyPSS != nil {
			if err := s.pss.matchesKey(keyPSS); err != nil {
				return err
			}
		}
		if err := rsa.VerifyPSS(pub, h, s.digest.sum(message), signature, &rsa.PSSOptions{SaltLength: s.salt}); err != nil {
			return err
		}
		// rsa.VerifyPSS reads a salt length of 0 as "any"; the parameters say
		// empty, so empty it has to be (RFC 8017 §8.1.2).
		if s.salt == 0 && !hasNoSalt(pub, h, signature) {
			return rsa.ErrVerification
		}
		return nil
	case ecdsaSig:
		pub, ok := signer.std.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return errWrongKeyType
		}
		// The value is the DER ECDSA-Sig-Value, which is what Go verifies.
		if !ecdsa.VerifyASN1(pub, s.digest.sum(message), signature) {
			return errors.New("ecdsa verification failed")
		}
	case sm2Sig:
		return verifySM2(signer.gm.PublicKey, message, signature)
	case ed25519Sig:
		pub, ok := signer.std.PublicKey.(ed25519.PublicKey)
		if !ok {
			return errWrongKeyType
		}
		if !ed25519.Verify(pub, message, signature) {
			return errors.New("ed25519 verification failed")
		}
	case ed448Sig:
		pub, err := ed448Key(signer)
		if err != nil {
			return err
		}
		// Pure mode, no context (RFC 8419 §2.4).
		if !ed448.Verify(pub, message, signature, "") {
			return errors.New("ed448 verification failed")
		}
	case mlDSASig:
		pub, ok := signer.std.PublicKey.(*mldsa.PublicKey)
		if !ok || pub.Parameters() != s.mlDSA.params {
			return errWrongKeyType
		}
		// Pure mode, empty context (RFC 9882 §3.2).
		return mldsa.Verify(pub, message, signature, nil)
	case slhDSASig:
		pub, err := slhdsaKey(signer, s.slhDSA)
		if err != nil {
			return err
		}
		// Pure mode, empty context (RFC 9814 §2).
		if !slhdsa.Verify(pub, slhdsa.NewMessage(message), signature, nil) {
			return errors.New("slh-dsa verification failed")
		}
	}
	return nil
}

package cms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	sha256sum "crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/ed448"
	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/emmansun/gmsm/smx509"
)

type testSigner struct {
	name    string
	leaf    *x509.Certificate
	leafDER []byte
	extra   [][]byte // certificates the chain needs besides the leaf
	sigAlg  testAlg
	digAlgs [2]testAlg // digestAlgorithm: without and with signed attributes
	digest  digestKind
	sign    func(message []byte) []byte
}

// testPKI is one RSA root issuing every signer: a leaf per signature
// family, an intermediate with a leaf under it, and the leaves the chain
// rules are exercised with.  The test messages are assembled by hand, not
// through the package's own ASN.1 tags.
type testPKI struct {
	root     *x509.Certificate
	rootDER  []byte
	rootKey  *rsa.PrivateKey
	leafKey  *rsa.PrivateKey
	interKey *rsa.PrivateKey
	roots    *x509.CertPool
	content  []byte

	rsa, sha256RSA, pss, ecdsa, ed25519, ed448, ml44, ml65, slh, shakeSlh *testSigner
	expired, forged, viaInter, ski                                        *testSigner
	twinDER                                                               []byte
	all                                                                   []*testSigner
}

// testAlg is an AlgorithmIdentifier under construction; nil parameters are
// absent.
type testAlg struct {
	oid    asn1.ObjectIdentifier
	params []byte
}

// spec is one SignerInfo under construction.
type spec struct {
	version   int
	sid       []byte
	digestAlg testAlg
	attrs     []byte // the SignedAttributes DER, the bytes under the [0] tag; nil = no signed attributes
	attrTag   byte   // of the signedAttrs field; 0 means the constructed [0]
	sigAlg    testAlg
	signature []byte // nil = sign at build time
	sign      func(message []byte) []byte
}

// message is a signed-data under construction; the cases take a valid one
// apart field by field.
type message struct {
	version      int
	contentType  asn1.ObjectIdentifier
	eContentType asn1.ObjectIdentifier
	eContent     []byte
	certs        [][]byte
	crls         [][]byte
	sis          []spec
	content      []byte
	roots        *x509.CertPool
	sm2Roots     *smx509.CertPool
	trailing     []byte
}

type verifyCase struct {
	name    string
	build   func(p *testPKI) *message
	wantErr string // a substring of the rejection; empty accepts
}

var (
	algRSAEnc       = testAlg{oidRSAEncryption, asn1.NullBytes}
	algSHA256RSA    = testAlg{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, asn1.NullBytes}
	algSHA1RSA      = testAlg{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, asn1.NullBytes}
	algECDSASHA256  = testAlg{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, nil}
	algEd25519      = testAlg{oidEd25519, nil}
	algEd448        = testAlg{oidEd448, nil}
	algML44         = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, nil}
	algML65         = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, nil}
	algSLH128s      = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, nil}
	algSLHShake128s = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 26}, nil}

	digSHA1        = testAlg{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}, nil}
	digSHA224      = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}, nil}
	digSHA256      = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}, nil}
	digSHA384      = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}, nil}
	digSHA512      = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}, nil}
	digShake128    = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 11}, nil}
	digShake256    = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 12}, nil}
	digShake256Len = testAlg{
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 18}, derOf(shake256Bits),
	}
	digShake256Len256 = testAlg{
		asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 18}, derOf(256),
	}
	digSHA3_256 = testAlg{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 8}, nil}

	oidSubjectKeyIdentifier = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidBasicConstraints     = asn1.ObjectIdentifier{2, 5, 29, 19}

	leafKeyID = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}

	leafValid     = time.Date(2024, time.January, 1, 0, 0, 0, 0, time.UTC)
	chainValid    = time.Date(2019, time.January, 1, 0, 0, 0, 0, time.UTC)
	leafExpires   = time.Date(2035, time.January, 1, 0, 0, 0, 0, time.UTC)
	expiredBegin  = time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	expiredEnd    = time.Date(2021, time.January, 1, 0, 0, 0, 0, time.UTC)
	signingWindow = time.Date(2020, time.June, 1, 12, 0, 0, 0, time.UTC)

	testPKIOnce = sync.OnceValues(newTestPKI)
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func derOf(v any) []byte { return must(asn1.Marshal(v)) }

// derTLV is one TLV with a minimally encoded length around the concatenated
// content.
func derTLV(tag byte, content ...[]byte) []byte {
	body := slices.Concat(content...)
	var head []byte
	switch n := len(body); {
	case n < 0x80:
		head = []byte{tag, byte(n)}
	case n < 0x100:
		head = []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		head = []byte{tag, 0x82, byte(n >> 8), byte(n)} //nolint:gosec // the case bounds n, so every octet is in range
	default:
		head = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)} //nolint:gosec // the case bounds n, so every octet is in range
	}
	return append(head, body...)
}

func utcTime(at time.Time) []byte {
	return derTLV(0x17, []byte(at.UTC().Format("060102150405")+"Z"))
}

// nameDER is a Name holding one commonName.
func nameDER(cn string) []byte {
	atv := derTLV(0x30, derTLV(0x06, []byte{0x55, 0x04, 0x03}), derTLV(0x0c, []byte(cn)))
	return derTLV(0x30, derTLV(0x31, atv))
}

func (a testAlg) der() []byte { return derTLV(0x30, derOf(a.oid), a.params) }

// setOf is a SET OF AttributeValue holding the given values.
func setOf(values ...[]byte) asn1.RawValue {
	return asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
		Bytes: slices.Concat(values...), FullBytes: derTLV(0x31, values...),
	}
}

// attrsContent is the content of a SignedAttributes SET — the bytes under
// the SignerInfo's [0] tag; the SET itself, tag included, is what the
// signature covers.
func attrsContent(attrs signedAttributes) []byte {
	var set asn1.RawValue
	_, err := asn1.Unmarshal(must(attrs.encoding()), &set)
	if err != nil {
		panic(err)
	}
	return set.Bytes
}

// testAttrs are the signed attributes of a valid SignerInfo, with a signing
// time when asked.
func testAttrs(digest digestKind, content []byte, eContentType asn1.ObjectIdentifier, at *time.Time) signedAttributes {
	attrs := signedAttributes{
		{oidContentType, setOf(derOf(eContentType))},
		{oidMessageDigest, setOf(derTLV(0x04, digest.sum(content)))},
	}
	if at != nil {
		attrs = append(attrs, attribute{oidSigningTime, setOf(utcTime(*at))})
	}
	return attrs
}

// pssHash, pssMGF, pssSalt and pssTrailer are the four fields of
// RSASSA-PSS-params; pssAlg wraps whichever are present in an id-RSASSA-PSS identifier.
func pssHash(a testAlg) []byte {
	return derTLV(0xA0, a.der())
}

func pssMGF(a testAlg) []byte {
	return derTLV(0xA1, derTLV(0x30, derOf(oidMGF1), a.der()))
}

func pssSalt(n int) []byte { return derTLV(0x82, derOf(n)[2:]) }

func pssTrailer(n int) []byte { return derTLV(0x83, derOf(n)[2:]) }

func pssAlg(fields ...[]byte) testAlg {
	return testAlg{oidRSASSAPSS, derTLV(0x30, fields...)}
}

// spki is a SubjectPublicKeyInfo for a key the standard library cannot marshal.
func spki(alg asn1.ObjectIdentifier, key []byte) []byte {
	return derOf(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: alg},
		PublicKey: asn1.BitString{Bytes: key, BitLength: 8 * len(key)},
	})
}

// issue builds a certificate for spki, issued with key by issuer (nil = a
// self-signed root).  ski and isCA add the two extensions a chain needs.
func issue(issuer *x509.Certificate, key *rsa.PrivateKey, spkiDER []byte, serial int64, cn string, validity [2]time.Time, ski []byte, isCA bool) []byte {
	issuerName := nameDER(cn)
	if issuer != nil {
		issuerName = issuer.RawSubject
	}
	critical := derTLV(0x01, []byte{0xFF})
	parts := [][]byte{
		derTLV(0xA0, derTLV(0x02, []byte{0x02})), // version v3
		derOf(serial),
		algSHA256RSA.der(),
		issuerName,
		derTLV(0x30, utcTime(validity[0]), utcTime(validity[1])),
		nameDER(cn),
		spkiDER,
	}
	var exts []byte
	if ski != nil {
		exts = append(exts, derTLV(0x30, derOf(oidSubjectKeyIdentifier), derTLV(0x04, derTLV(0x04, ski)))...)
	}
	if isCA {
		basic := derTLV(0x30, derTLV(0x01, []byte{0xFF}))
		exts = append(exts, derTLV(0x30, derOf(oidBasicConstraints), critical, derTLV(0x04, basic))...)
	}
	if len(exts) > 0 {
		parts = append(parts, derTLV(0xA3, derTLV(0x30, exts)))
	}
	tbs := derTLV(0x30, parts...)
	sum := sha256sum.Sum256(tbs)
	sig := must(rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:]))
	return derTLV(0x30, tbs, algSHA256RSA.der(), derTLV(0x03, append([]byte{0x00}, sig...)))
}

func newRSAKey() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) }

func rsaSPKI(key *rsa.PrivateKey) []byte {
	return must(x509.MarshalPKIXPublicKey(&key.PublicKey))
}

// pkcs1Sign is the RSA PKCS #1 v1.5 signature over the SHA-256 of message.
func pkcs1Sign(key *rsa.PrivateKey) func([]byte) []byte {
	return func(message []byte) []byte {
		sum := sha256sum.Sum256(message)
		return must(rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:]))
	}
}

// loadTestPKI builds the PKI once for the package's tests.
func loadTestPKI(t *testing.T) *testPKI {
	t.Helper()
	return must(testPKIOnce())
}

func newTestPKI() (*testPKI, error) {
	p := &testPKI{content: []byte("the detached content, 2026-12-22")}
	p.roots = x509.NewCertPool()
	rootKey, leafKey, interKey := newRSAKey(), newRSAKey(), newRSAKey()
	p.rootKey, p.interKey, p.leafKey = rootKey, interKey, leafKey
	var err error

	p.rootDER = issue(nil, rootKey, rsaSPKI(rootKey), 1, "ZJDNS CMS Test Root",
		[2]time.Time{chainValid, leafExpires}, nil, true)
	if p.root, err = x509.ParseCertificate(p.rootDER); err != nil {
		return nil, fmt.Errorf("the test root: %w", err)
	}
	p.roots.AddCert(p.root)
	interDER := issue(p.root, rootKey, rsaSPKI(interKey), 2, "ZJDNS CMS Test Intermediate",
		[2]time.Time{chainValid, leafExpires}, nil, true)
	inter, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, fmt.Errorf("the test intermediate: %w", err)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ed448Pub, ed448Priv, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return nil, err
	}
	ml65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	slhPub, slhPriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	if err != nil {
		return nil, err
	}
	shakePub, shakePriv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_128s)
	if err != nil {
		return nil, err
	}
	slhSign := func(priv *slhdsa.PrivateKey) func([]byte) []byte {
		return func(message []byte) []byte {
			return must(slhdsa.SignDeterministic(priv, slhdsa.NewMessage(message), nil))
		}
	}
	slhBytes := func(pub slhdsa.PublicKey) []byte { return must(pub.MarshalBinary()) }
	ecdsaSign := func(message []byte) []byte {
		sum := sha256sum.Sum256(message)
		return must(ecdsa.SignASN1(rand.Reader, ecKey, sum[:]))
	}
	pssSign := func(message []byte) []byte {
		sum := sha256sum.Sum256(message)
		return must(rsa.SignPSS(rand.Reader, leafKey, crypto.SHA256, sum[:],
			&rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}))
	}
	mldsaSign := func(priv *mldsa.PrivateKey) func([]byte) []byte {
		return func(message []byte) []byte { return must(priv.SignDeterministic(message, nil)) }
	}

	// leafOf issues a leaf for key under the root (under the intermediate
	// for viaInter) and wraps it with the signing operation.
	leafOf := func(serial int64, cn string, keyDER []byte, validity [2]time.Time, ski []byte) (*x509.Certificate, []byte, error) {
		der := issue(p.root, rootKey, keyDER, serial, cn, validity, ski, false)
		cert, err := x509.ParseCertificate(der)
		return cert, der, err
	}
	leafSPKI := rsaSPKI(leafKey)
	newSigner := func(name string, serial int64, keyDER []byte, validity [2]time.Time, ski []byte,
		sigAlg testAlg, digests [2]testAlg, digest digestKind, sign func([]byte) []byte,
	) (*testSigner, error) {
		leaf, leafDER, err := leafOf(serial, "ZJDNS CMS Test "+name, keyDER, validity, ski)
		if err != nil {
			return nil, fmt.Errorf("%s leaf: %w", name, err)
		}
		return &testSigner{
			name: name, leaf: leaf, leafDER: leafDER,
			sigAlg: sigAlg, digAlgs: digests, digest: digest, sign: sign,
		}, nil
	}
	sha256Pair := [2]testAlg{digSHA256, digSHA256}
	sha512Pair := [2]testAlg{digSHA512, digSHA512}
	via := [2]time.Time{leafValid, leafExpires}
	expiredWindow := [2]time.Time{expiredBegin, expiredEnd}
	p.all = []*testSigner{
		must(newSigner("rsaEncryption", 10, leafSPKI, via, nil, algRSAEnc, sha256Pair, sha256, pkcs1Sign(leafKey))),
		must(newSigner("sha256WithRSAEncryption", 10, leafSPKI, via, nil, algSHA256RSA, sha256Pair, sha256, pkcs1Sign(leafKey))),
		must(newSigner("rsassa-pss", 10, leafSPKI, via, nil,
			pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32)), sha256Pair, sha256, pssSign)),
		must(newSigner("ecdsa-with-SHA256", 20, must(x509.MarshalPKIXPublicKey(&ecKey.PublicKey)), via, nil,
			algECDSASHA256, sha256Pair, sha256, ecdsaSign)),
		must(newSigner("id-Ed25519", 30, must(x509.MarshalPKIXPublicKey(edPub)), via, nil, algEd25519, sha512Pair, sha512,
			func(m []byte) []byte { return ed25519.Sign(edPriv, m) })),
		must(newSigner("id-Ed448", 40, spki(oidEd448, ed448Pub), via, nil, algEd448,
			[2]testAlg{digShake256, digShake256Len}, shake256, func(m []byte) []byte { return ed448.Sign(ed448Priv, m, "") })),
		must(newSigner("id-ml-dsa-44", 50, must(x509.MarshalPKIXPublicKey(ml44.Public())), via, nil, algML44, sha512Pair, sha512, mldsaSign(ml44))),
		must(newSigner("id-ml-dsa-65", 51, must(x509.MarshalPKIXPublicKey(ml65.Public())), via, nil, algML65, sha512Pair, sha512, mldsaSign(ml65))),
		must(newSigner("id-slh-dsa-sha2-128s", 60, spki(algSLH128s.oid, slhBytes(slhPub)), via, nil,
			algSLH128s, sha256Pair, sha256, slhSign(&slhPriv))),
		must(newSigner("id-slh-dsa-shake-128s", 61, spki(algSLHShake128s.oid, slhBytes(shakePub)), via, nil,
			algSLHShake128s, [2]testAlg{digShake128, digShake128}, shake128, slhSign(&shakePriv))),
	}
	p.rsa, p.sha256RSA, p.pss = p.all[0], p.all[1], p.all[2]
	p.ecdsa, p.ed25519, p.ed448 = p.all[3], p.all[4], p.all[5]
	p.ml44, p.ml65, p.slh, p.shakeSlh = p.all[6], p.all[7], p.all[8], p.all[9]

	p.expired = must(newSigner("expired", 70, leafSPKI, expiredWindow, nil, algRSAEnc, sha256Pair, sha256, pkcs1Sign(leafKey)))

	// The special leaves are RSA signers on certificates the chain rules are exercised with.
	skiSigner := func(serial int64, cn string, keyDER, ski []byte) (*testSigner, error) {
		return newSigner(cn, serial, keyDER, via, ski, algRSAEnc, sha256Pair, sha256, pkcs1Sign(leafKey))
	}
	if p.ski, err = skiSigner(80, "with a subjectKeyIdentifier", leafSPKI, leafKeyID); err != nil {
		return nil, err
	}
	forgedDER := issue(p.root, interKey, leafSPKI, 81, "ZJDNS CMS Test forged", via, nil, false)
	forged, err := x509.ParseCertificate(forgedDER)
	if err != nil {
		return nil, err
	}
	p.forged = &testSigner{
		name: "forged", leaf: forged, leafDER: forgedDER,
		sigAlg: algRSAEnc, digAlgs: sha256Pair, digest: sha256, sign: pkcs1Sign(leafKey),
	}
	viaInterDER := issue(inter, interKey, leafSPKI, 82, "ZJDNS CMS Test under Intermediate", via, nil, false)
	viaInter, err := x509.ParseCertificate(viaInterDER)
	if err != nil {
		return nil, err
	}
	p.viaInter = &testSigner{
		name: "via the intermediate", leaf: viaInter, leafDER: viaInterDER, extra: [][]byte{interDER},
		sigAlg: algRSAEnc, digAlgs: sha256Pair, digest: sha256, sign: pkcs1Sign(leafKey),
	}
	p.twinDER = issue(p.root, rootKey, must(x509.MarshalPKIXPublicKey(&ecKey.PublicKey)), 10, "ZJDNS CMS Test twin", via, nil, false)
	return p, nil
}

// iasn is the issuerAndSerialNumber naming cert.
func iasn(cert *x509.Certificate) []byte {
	return derTLV(0x30, cert.RawIssuer, derOf(cert.SerialNumber))
}

func (p *testPKI) spec(s *testSigner, attrs bool) spec {
	sp := spec{version: cmsV1, sid: iasn(s.leaf), sign: s.sign}
	sp.digestAlg = s.digAlgs[0]
	if attrs {
		sp.digestAlg = s.digAlgs[1]
		sp.attrs = attrsContent(testAttrs(s.digest, p.content, oidData, nil))
	}
	sp.sigAlg = s.sigAlg
	return sp
}

// valid is a message s signs as the RFCs want it.
func (p *testPKI) valid(s *testSigner, attrs bool) *message {
	m := &message{
		version: cmsV1, contentType: oidSignedData, eContentType: oidData, content: p.content, roots: p.roots,
		certs: [][]byte{s.leafDER, p.rootDER},
	}
	m.certs = append(m.certs, s.extra...)
	m.sis = []spec{p.spec(s, attrs)}
	return m
}

// signed is a message s signs with the given digest and identifiers.
func (p *testPKI) signed(s *testSigner, digest digestKind, digAlg, sigAlg testAlg) *message {
	m := p.valid(s, true)
	m.sis[0].digestAlg, m.sis[0].sigAlg = digAlg, sigAlg
	m.sis[0].attrs = attrsContent(testAttrs(digest, p.content, oidData, nil))
	return m
}

// signedAt is a valid message whose signed attributes name a signing time.
func (p *testPKI) signedAt(s *testSigner, at time.Time) *message {
	m := p.valid(s, true)
	m.sis[0].attrs = attrsContent(testAttrs(s.digest, p.content, oidData, &at))
	return m
}

// der assembles the ContentInfo by hand.
func (m *message) der() []byte {
	digests := make([][]byte, 0, len(m.sis))
	sis := make([][]byte, 0, len(m.sis))
	for i := range m.sis {
		sp := &m.sis[i]
		digests = append(digests, sp.digestAlg.der())
		parts := [][]byte{derOf(sp.version), sp.sid, sp.digestAlg.der()}
		if sp.attrs != nil {
			tag := sp.attrTag
			if tag == 0 {
				tag = 0xA0
			}
			parts = append(parts, derTLV(tag, sp.attrs))
		}
		if sp.signature == nil {
			signed := m.content
			if len(sp.attrs) > 0 {
				signed = derTLV(0x31, sp.attrs)
			}
			sp.signature = sp.sign(signed)
		}
		parts = append(parts, sp.sigAlg.der(), derTLV(0x04, sp.signature))
		sis = append(sis, derTLV(0x30, parts...))
	}
	eci := derTLV(0x30, derOf(m.eContentType))
	if m.eContent != nil {
		eci = derTLV(0x30, derOf(m.eContentType), derTLV(0xA0, derTLV(0x04, m.eContent)))
	}
	sd := [][]byte{derOf(m.version), derTLV(0x31, digests...), eci}
	if m.certs != nil {
		sd = append(sd, derTLV(0xA0, m.certs...))
	}
	if m.crls != nil {
		sd = append(sd, derTLV(0xA1, m.crls...))
	}
	sd = append(sd, derTLV(0x31, sis...))
	der := derTLV(0x30, derOf(m.contentType), derTLV(0xA0, derTLV(0x30, sd...)))
	return append(der, m.trailing...)
}

func (m *message) verify() error {
	return VerifyDetached(m.der(), m.content, Options{Roots: m.roots, SM2Roots: m.sm2Roots})
}

func runCases(t *testing.T, cases []verifyCase) {
	t.Helper()
	p := loadTestPKI(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.build(p).verify()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatal("accepted")
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("rejected for another reason: want %q, got %q", tc.wantErr, err)
			}
		})
	}
}

// rehash points the first SignerInfo at other signed attributes.
func rehash(m *message, attrs signedAttributes) {
	m.sis[0].attrs = attrsContent(attrs)
}

func TestVerifyDetached(t *testing.T) {
	runCases(t, []verifyCase{
		{"signed attributes", func(p *testPKI) *message { return p.valid(p.rsa, true) }, ""},
		{"no signed attributes", func(p *testPKI) *message { return p.valid(p.rsa, false) }, ""},
		{"two signers", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis = append(m.sis, p.spec(p.ed25519, true))
			m.certs = append(m.certs, p.ed25519.leafDER)
			return m
		}, ""},
		{"two signers, the second one broken", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis = append(m.sis, p.spec(p.ed25519, true))
			m.sis[1].signature = []byte{1}
			return m
		}, "signer 2 of 2"},
		{"the leaf twice in the set", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, p.rsa.leafDER)
			return m
		}, ""},
		{"a CRL in the crls field", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.crls = [][]byte{derTLV(0x30, derTLV(0x02, []byte{0x01}))}
			return m
		}, ""},
		{"an obsolete extended certificate", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, derTLV(0xA0, derTLV(0x30)))
			return m
		}, ""},
		{"the leaf's intermediate in the set", func(p *testPKI) *message { return p.valid(p.viaInter, true) }, ""},
		{"the expired leaf at its signing time", func(p *testPKI) *message { return p.signedAt(p.expired, signingWindow) }, ""},
		{"a signing time as GeneralizedTime", func(p *testPKI) *message {
			m := p.valid(p.expired, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			attrs = append(attrs, attribute{oidSigningTime, setOf(derTLV(0x18, []byte("20200601120000Z")))})
			rehash(m, attrs)
			return m
		}, ""},
		{"subjectKeyIdentifier signer", func(p *testPKI) *message {
			m := p.valid(p.ski, true)
			m.version, m.sis[0].version = cmsV3, cmsV3
			m.sis[0].sid = derTLV(0x80, leafKeyID)
			return m
		}, ""},
		{"a non-data content type at version 3", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version, m.eContentType = cmsV3, oidSignedData
			rehash(m, testAttrs(sha256, p.content, oidSignedData, nil))
			return m
		}, ""},

		// The ContentInfo and the SignedData.
		{"trailing bytes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.trailing = []byte{0}
			return m
		}, "trailing bytes"},
		{"the eContent is present", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.eContent = p.content
			return m
		}, "not a detached signature"},
		{"another content type", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.contentType = oidData
			return m
		}, "is not signed-data"},
		{"no signers", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis = nil
			return m
		}, "no SignerInfo"},
		{"an empty certificate set", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = [][]byte{}
			return m
		}, "empty"},
		{"no certificate set", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = nil
			return m
		}, "empty"},
		{"a nil roots pool", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.roots = nil
			return m
		}, "nil roots"},
		{"a malformed certificate", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, derTLV(0x30, derTLV(0x02, []byte{0x01})))
			return m
		}, "parsing certificate"},
		{"a value that is not a CertificateChoice", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, derTLV(0x85, derTLV(0x30)))
			return m
		}, "not a CertificateChoice"},
		{"a value that is not a RevocationInfoChoice", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.crls = [][]byte{derTLV(0x82, derTLV(0x30))}
			return m
		}, "not a RevocationInfoChoice"},

		// The version rule of RFC 5652 §5.1.
		{"SignedData version 3 over a version-1 signer", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV3
			return m
		}, "SignedData version"},
		{"SignedData version 1 over a subjectKeyIdentifier signer", func(p *testPKI) *message {
			m := p.valid(p.ski, true)
			m.sis[0].version, m.sis[0].sid = cmsV3, derTLV(0x80, leafKeyID)
			return m
		}, "SignedData version"},
		{"SignerInfo version 2", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].version = 2
			return m
		}, "does not go with its SignerIdentifier"},
		{"SignerInfo version 4", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].version = cmsV4
			return m
		}, "does not go with its SignerIdentifier"},
		{"a subjectKeyIdentifier under version 1", func(p *testPKI) *message {
			m := p.valid(p.ski, true)
			m.sis[0].sid = derTLV(0x80, leafKeyID)
			return m
		}, "does not go with its SignerIdentifier"},
		{"an issuerAndSerialNumber under version 3", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version, m.sis[0].version = cmsV3, cmsV3
			return m
		}, "does not go with its SignerIdentifier"},
		{"a v1 attribute certificate at version 1", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, derTLV(0xA1, derTLV(0x30)))
			return m
		}, "SignedData version"},
		{"a v1 attribute certificate at version 3", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV3
			m.certs = append(m.certs, derTLV(0xA1, derTLV(0x30)))
			return m
		}, ""},
		{"a v2 attribute certificate at version 3", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV3
			m.certs = append(m.certs, derTLV(0xA2, derTLV(0x30)))
			return m
		}, "SignedData version"},
		{"a v2 attribute certificate at version 4", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV4
			m.certs = append(m.certs, derTLV(0xA2, derTLV(0x30)))
			return m
		}, ""},
		{"an other certificate at version 4", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV4
			m.certs = append(m.certs, derTLV(0xA3, derTLV(0x30)))
			return m
		}, "SignedData version"},
		{"an other certificate at version 5", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV5
			m.certs = append(m.certs, derTLV(0xA3, derTLV(0x30)))
			return m
		}, ""},
		{"an other CRL at version 1", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.crls = [][]byte{derTLV(0xA1, derTLV(0x30))}
			return m
		}, "SignedData version"},
		{"an other CRL at version 5", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.version = cmsV5
			m.crls = [][]byte{derTLV(0xA1, derTLV(0x30))}
			return m
		}, ""},
		{"a non-data content type at version 1", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.eContentType = oidSignedData
			rehash(m, testAttrs(sha256, p.content, oidSignedData, nil))
			return m
		}, "SignedData version"},

		// Who signed.
		{"the signer names no certificate", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].sid = derTLV(0x30, p.rsa.leaf.RawIssuer, derOf(999))
			return m
		}, "names no certificate"},
		{"the signer names two certificates", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.certs = append(m.certs, p.twinDER)
			return m
		}, "two certificates"},
		{"a wrong key identifier", func(p *testPKI) *message {
			m := p.valid(p.ski, true)
			m.version, m.sis[0].version = cmsV3, cmsV3
			m.sis[0].sid = derTLV(0x80, []byte{9, 9, 9})
			return m
		}, "names no certificate"},

		// The signature and the attributes.
		{"a flipped signature byte", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			sig := p.rsa.sign(m.sis[0].attrs)
			sig[len(sig)-1] ^= 1
			m.sis[0].signature = sig
			return m
		}, "verifying the signature"},
		{"the content is not what was signed", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.content = append(m.content, '!')
			return m
		}, "does not match the content"},
		{"no content-type attribute", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			rehash(m, testAttrs(sha256, p.content, oidData, nil)[1:])
			return m
		}, "one each"},
		{"no message-digest attribute", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			rehash(m, testAttrs(sha256, p.content, oidData, nil)[:1])
			return m
		}, "one each"},
		{"two content-type attributes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			rehash(m, append(slices.Clone(attrs), attrs[0]))
			return m
		}, "one each"},
		{"two message-digest attributes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			rehash(m, append(slices.Clone(attrs), attrs[1]))
			return m
		}, "one each"},
		{"two values in the message-digest", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			digest := derTLV(0x04, sha256.sum(p.content))
			rehash(m, signedAttributes{
				{oidContentType, setOf(derOf(oidData))},
				{oidMessageDigest, setOf(digest, digest)},
			})
			return m
		}, "exactly one value"},
		{"the content-type names another type", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			rehash(m, signedAttributes{
				{oidContentType, setOf(derOf(oidSignedData))},
				{oidMessageDigest, setOf(derTLV(0x04, sha256.sum(p.content)))},
			})
			return m
		}, "does not name the eContentType"},
		{"the message-digest is not an OCTET STRING", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			rehash(m, signedAttributes{
				{oidContentType, setOf(derOf(oidData))},
				{oidMessageDigest, setOf(derTLV(0x14, sha256.sum(p.content)))},
			})
			return m
		}, "not an OCTET STRING"},
		{"empty signed attributes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].attrs = []byte{}
			return m
		}, "empty"},
		{"unsorted signed attributes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			ct := attribute{oidContentType, setOf(derOf(oidData))}
			md := attribute{oidMessageDigest, setOf(derTLV(0x04, sha256.sum(p.content)))}
			m.sis[0].attrs = slices.Concat(derOf(md), derOf(ct))
			return m
		}, "not DER"},
		{"a primitive signedAttrs field", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].attrTag = 0x80
			return m
		}, "not a SET OF"},
		{"a signed attribute that is not a SEQUENCE", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].attrs = derTLV(0x31, derTLV(0x30))
			return m
		}, "not an Attribute"},
		{"attribute values that are not a SET", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			ct := attribute{oidContentType, setOf(derOf(oidData))}
			md := attribute{oidMessageDigest, asn1.RawValue{FullBytes: derTLV(0x30, derTLV(0x04, sha256.sum(p.content)))}}
			m.sis[0].attrs = slices.Concat(derOf(ct), derOf(md))
			return m
		}, "not a SET"},

		// The signing time.
		{
			"the expired leaf without a signing time", func(p *testPKI) *message { return p.valid(p.expired, true) },
			"validating the signer's certificate",
		},
		{"a signing time before the leaf is valid", func(p *testPKI) *message {
			return p.signedAt(p.rsa, time.Date(2023, time.June, 1, 0, 0, 0, 0, time.UTC))
		}, "validating the signer's certificate"},
		{"a signing time after the leaf expires", func(p *testPKI) *message {
			return p.signedAt(p.expired, time.Date(2021, time.June, 1, 0, 0, 0, 0, time.UTC))
		}, "validating the signer's certificate"},
		{"two signing-time attributes", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, &signingWindow)
			rehash(m, append(attrs, attribute{oidSigningTime, setOf(utcTime(leafValid))}))
			return m
		}, "two signing-time"},
		{"a signing time with two values", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			rehash(m, append(attrs, attribute{oidSigningTime, setOf(utcTime(signingWindow), utcTime(leafValid))}))
			return m
		}, "exactly one value"},
		{"a signing time without seconds", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			rehash(m, append(attrs, attribute{oidSigningTime, setOf(derTLV(0x17, []byte("2006011200Z")))}))
			return m
		}, "signing-time attribute"},
		{"a signing time with fractional seconds", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			attrs := testAttrs(sha256, p.content, oidData, nil)
			rehash(m, append(attrs, attribute{oidSigningTime, setOf(derTLV(0x18, []byte("20200601120000.000Z")))}))
			return m
		}, "signing-time attribute"},

		// The chain.
		{
			"a leaf forged under the root's name", func(p *testPKI) *message { return p.valid(p.forged, true) },
			"validating the signer's certificate",
		},
		{"a root the pool does not hold", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.roots = x509.NewCertPool()
			return m
		}, "validating the signer's certificate"},
		{"the intermediate missing from the set", func(p *testPKI) *message {
			m := p.valid(p.viaInter, true)
			m.certs = [][]byte{p.viaInter.leafDER, p.rootDER}
			return m
		}, "validating the signer's certificate"},
	})
}

// The DER-only parse is the depth bound: a million nested wrappers are the
// decoder's own error, never a recursion through this package.
func TestVerifyDetachedDeepNesting(t *testing.T) {
	p := loadTestPKI(t)
	der := p.valid(p.rsa, true).der()
	const depth = 1 << 20

	// BER: 24 80 <content> 00 00, nested.
	indefinite := make([]byte, 0, 4*depth+len(der))
	for range depth {
		indefinite = append(indefinite, 0x24, 0x80)
	}
	indefinite = append(indefinite, der...)
	for range depth {
		indefinite = append(indefinite, 0x00, 0x00)
	}
	if err := VerifyDetached(indefinite, p.content, Options{Roots: p.roots}); err == nil {
		t.Fatal("a BER-encoded message was accepted")
	}

	// DER: 30 84 <4-byte length> <content>, nested around the SignedData
	// itself, so the decoder walks every level before it meets a type.
	nested := make([]byte, 0, 6*depth+len(der))
	for i := range depth {
		nested = append(nested, 0x30, 0x84)
		n := 6*(depth-i-1) + len(der)
		nested = append(nested, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)) //nolint:gosec // the loop bounds n, so every octet is in range
	}
	nested = append(nested, der...)
	wrapped := derTLV(0x30, derOf(oidSignedData), derTLV(0xA0, nested))
	if err := VerifyDetached(wrapped, p.content, Options{Roots: p.roots}); err == nil {
		t.Fatal("a million nested SEQUENCEs were accepted")
	}
}

// tlvSplit reads one DER TLV from the front of b, returning the header plus
// content bytes and the remainder.
func tlvSplit(b []byte) (head, content, rest []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, nil, false
	}
	l := int(b[1])
	pos := 2
	if l&0x80 != 0 {
		n := l & 0x7F
		if n == 0 || n > 2 || len(b) < 2+n {
			return nil, nil, nil, false
		}
		l = 0
		for i := range n {
			l = l<<8 | int(b[2+i])
		}
		pos = 2 + n
	}
	if len(b) < pos+l {
		return nil, nil, nil, false
	}
	return b[:pos+l], b[pos : pos+l], b[pos+l:], true
}

// A ContentInfo whose wrapped value carries trailing bytes after the
// SignedData is refused with its own error — not the nil-wrapped "%!w(<nil>)"
// the shared err/len(rest) branch produced (the ContentInfo-level trailing
// bytes already have their own message).
func TestVerifyDetachedTrailingBytesInsideContent(t *testing.T) {
	p := loadTestPKI(t)
	m := p.valid(p.rsa, false)
	der := m.der()

	// outer = SEQUENCE { OID, [0] { SignedData } }; re-wrap the [0] with one
	// junk byte after the SignedData SEQUENCE, keeping every length honest.
	_, outerBody, _, ok := tlvSplit(der)
	if !ok {
		t.Fatal("outer SEQUENCE unparsable")
	}
	oidHead, _, rest, ok := tlvSplit(outerBody)
	if !ok {
		t.Fatal("OID TLV unparsable")
	}
	wrapHead, wrapContent, rest2, ok := tlvSplit(rest)
	if !ok || len(rest2) != 0 {
		t.Fatalf("content [0] wrapper unparsable or has a sibling (ok=%t, rest=%d)", ok, len(rest2))
	}
	// wrapContent = the intact SignedData SEQUENCE — re-wrap it with one
	// junk byte after it, inside the [0], every length honest.
	newWrap := derTLV(wrapHead[0], wrapContent, []byte{0x00})
	broken := derTLV(0x30, oidHead, newWrap)

	err := VerifyDetached(broken, m.content, Options{Roots: m.roots})
	if err == nil {
		t.Fatal("trailing bytes inside the content accepted")
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Fatalf("error wraps a nil error: %v", err)
	}
	if !strings.Contains(err.Error(), "trailing bytes") {
		t.Fatalf("error does not name the trailing bytes: %v", err)
	}
}

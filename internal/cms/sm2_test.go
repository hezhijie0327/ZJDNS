package cms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// sm2PKI is an SM2 root issuing an intermediate and the leaves the GB/T
// 35275 rules are exercised with — GB/T 20518 certificates, signed with
// SM2-with-SM3 — and a second root nobody is issued by.
type sm2PKI struct {
	root, inter, leaf, viaInter, expired, other *smx509.Certificate
	rootKey, interKey                           *sm2.PrivateKey
	leafKey, viaInterKey, expiredKey            *sm2.PrivateKey
	roots, others                               *smx509.CertPool
	content                                     []byte
}

type sm2Case struct {
	name    string
	build   func(p *sm2PKI) *message
	wantErr string // a substring of the rejection; empty accepts
}

var (
	algSM3        = testAlg{oidSM3, nil}
	algSM2        = testAlg{oidSM2, nil}
	algSM2WithSM3 = testAlg{asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 501}, nil}
	oidGBData     = asn1.ObjectIdentifier{1, 2, 156, 10197, 6, 1, 4, 2, 1}

	sm2PKIOnce = sync.OnceValues(newSM2PKI)
)

// sm2Cert issues, under parent (nil = self-signed), an SM2 certificate
// signed with SM2-with-SM3, and returns it with its key.
func sm2Cert(parent *smx509.Certificate, parentKey *sm2.PrivateKey, serial int64, cn string, validity [2]time.Time, isCA bool) (*smx509.Certificate, *sm2.PrivateKey) {
	key := must(sm2.GenerateKey(rand.Reader))
	template := &smx509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"ZJDNS CMS Test"}},
		NotBefore:             validity[0],
		NotAfter:              validity[1],
		KeyUsage:              smx509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		SubjectKeyId:          []byte(fmt.Sprintf("sm2-key-%d", serial)),
		SignatureAlgorithm:    smx509.SM2WithSM3,
	}
	if isCA {
		template.KeyUsage |= smx509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der := must(smx509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey))
	return must(smx509.ParseCertificate(der)), key
}

func newSM2PKI() (*sm2PKI, error) {
	chain := [2]time.Time{chainValid, leafExpires}
	leaf := [2]time.Time{leafValid, leafExpires}
	p := &sm2PKI{
		content: []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?><TrustAnchor/>SM2"),
	}
	p.root, p.rootKey = sm2Cert(nil, nil, 1, "ZJDNS CMS Test SM2 Root", chain, true)
	p.inter, p.interKey = sm2Cert(p.root, p.rootKey, 2, "ZJDNS CMS Test SM2 Intermediate", chain, true)
	p.leaf, p.leafKey = sm2Cert(p.root, p.rootKey, 3, "ZJDNS CMS Test SM2 Leaf", leaf, false)
	p.viaInter, p.viaInterKey = sm2Cert(p.inter, p.interKey, 4, "ZJDNS CMS Test SM2 Leaf under an intermediate", leaf, false)
	p.expired, p.expiredKey = sm2Cert(p.root, p.rootKey, 5, "ZJDNS CMS Test SM2 Expired", [2]time.Time{expiredBegin, expiredEnd}, false)
	p.other, _ = sm2Cert(nil, nil, 6, "ZJDNS CMS Test SM2 Other Root", chain, true)
	p.roots, p.others = smx509.NewCertPool(), smx509.NewCertPool()
	p.roots.AddCert(p.root)
	p.others.AddCert(p.other)
	return p, nil
}

func loadSM2PKI(t *testing.T) *sm2PKI {
	t.Helper()
	return must(sm2PKIOnce())
}

// gmIASN is the issuerAndSerialNumber naming an SM2 certificate.
func gmIASN(cert *smx509.Certificate) []byte {
	return derTLV(0x30, cert.RawIssuer, derOf(cert.SerialNumber))
}

// sm2Sign signs the message as GB/T 35276 §9.4 has it: the default user ID,
// the value an SM2Signature.
func sm2Sign(key *sm2.PrivateKey) func([]byte) []byte {
	return func(message []byte) []byte {
		return must(sm2.SignASN1(rand.Reader, key, message, sm2.DefaultSM2SignerOpts))
	}
}

// sm2SignRaw signs the same way but emits R || S, 32 octets each — the bare
// form GB/T 35276 §7.3 does not define.
func sm2SignRaw(key *sm2.PrivateKey) func([]byte) []byte {
	return func(message []byte) []byte {
		var sig struct{ R, S *big.Int }
		der := must(sm2.SignASN1(rand.Reader, key, message, sm2.DefaultSM2SignerOpts))
		if _, err := asn1.Unmarshal(der, &sig); err != nil {
			panic(err)
		}
		out := make([]byte, 64)
		sig.R.FillBytes(out[:32])
		sig.S.FillBytes(out[32:])
		return out
	}
}

// gb is a GB/T 35275 message cert signs at the given SignerInfo version,
// with signed attributes when attrs is non-nil.
func (p *sm2PKI) gb(cert *smx509.Certificate, key *sm2.PrivateKey, version int, attrs []byte) *message {
	m := &message{
		version: gbV1, contentType: oidGBSignedData, eContentType: oidGBData, content: p.content, sm2Roots: p.roots,
		certs: [][]byte{cert.Raw, p.root.Raw},
		sis:   []spec{{version: version, sid: gmIASN(cert), digestAlg: algSM3, attrs: attrs, sigAlg: algSM2, sign: sm2Sign(key)}},
	}
	if cert == p.viaInter {
		m.certs = append(m.certs, p.inter.Raw)
	}
	return m
}

func (p *sm2PKI) gbAttrs() []byte {
	return attrsContent(testAttrs(sm3, p.content, oidGBData, nil))
}

// cms is an id-signedData message cert signs with SM2-1 and SM3 under RFC
// 5652's rules: version 1 with issuerAndSerialNumber, 3 with the key
// identifier.
func (p *sm2PKI) cms(cert *smx509.Certificate, key *sm2.PrivateKey, version int) *message {
	sp := spec{version: version, digestAlg: algSM3, attrs: attrsContent(testAttrs(sm3, p.content, oidData, nil)), sigAlg: algSM2, sign: sm2Sign(key)}
	sp.sid = gmIASN(cert)
	if version == cmsV3 {
		sp.sid = derTLV(0x80, cert.SubjectKeyId)
	}
	return &message{
		version: cmsV1, contentType: oidSignedData, eContentType: oidData, content: p.content,
		certs: [][]byte{cert.Raw, p.root.Raw}, sis: []spec{sp},
		sm2Roots: p.roots,
	}
}

func runSM2Cases(t *testing.T, cases []sm2Case) {
	t.Helper()
	p := loadSM2PKI(t)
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

func TestVerifyDetachedGB35275(t *testing.T) {
	runSM2Cases(t, []sm2Case{
		// GB/T 35275-2026: a SignerInfo at version 2.
		{"signed attributes", func(p *sm2PKI) *message { return p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs()) }, ""},
		{"no signed attributes", func(p *sm2PKI) *message { return p.gb(p.leaf, p.leafKey, gbV2, nil) }, ""},
		{"the message-digest attribute alone", func(p *sm2PKI) *message {
			// §8 asks for the message-digest attribute; a content-type is
			// no requirement of the format.
			attrs := signedAttributes{{oidMessageDigest, setOf(derTLV(0x04, sm3.sum(p.content)))}}
			return p.gb(p.leaf, p.leafKey, gbV2, attrsContent(attrs))
		}, ""},
		{"the signer under an intermediate", func(p *sm2PKI) *message { return p.gb(p.viaInter, p.viaInterKey, gbV2, p.gbAttrs()) }, ""},
		{"the expired leaf at its signing time", func(p *sm2PKI) *message {
			attrs := attrsContent(testAttrs(sm3, p.content, oidGBData, &signingWindow))
			return p.gb(p.expired, p.expiredKey, gbV2, attrs)
		}, ""},
		{"a certificate revocation list in the crls field", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.crls = [][]byte{derTLV(0x30, derTLV(0x02, []byte{0x01}))}
			return m
		}, ""},

		// The 2017 edition, still read: the same message at version 1.
		{"the 2017 edition with signed attributes", func(p *sm2PKI) *message { return p.gb(p.leaf, p.leafKey, gbV1, p.gbAttrs()) }, ""},
		{"the 2017 edition without signed attributes", func(p *sm2PKI) *message { return p.gb(p.leaf, p.leafKey, gbV1, nil) }, ""},

		// The version rules: signedData is 1 (Table 2), a SignerInfo 2, or the
		// 2017 edition's 1.
		{"signedData version 2", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.version = gbV2
			return m
		}, "GB/T 35275-2026 Table 2"},
		{"SignerInfo version 3", func(p *sm2PKI) *message { return p.gb(p.leaf, p.leafKey, cmsV3, p.gbAttrs()) }, "GB/T 35275-2026 §8"},
		{"the key identifier as SignerIdentifier", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sis[0].sid = derTLV(0x80, p.leaf.SubjectKeyId)
			return m
		}, "does not go with its SignerIdentifier"},

		// §8 defines a set of certificates and a set of certificate
		// revocation lists, nothing else.
		{"a version-2 attribute certificate in the set", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.certs = append(m.certs, derTLV(0xA2, derTLV(0x30)))
			return m
		}, "does not define"},
		{"an other-certificate-format value in the set", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.certs = append(m.certs, derTLV(0xA3, derTLV(0x30)))
			return m
		}, "does not define"},
		{"an other revocation info in the crls field", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.crls = [][]byte{derTLV(0xA1, derTLV(0x30))}
			return m
		}, "does not define"},

		// Table 3: SM3 for the digest, SM2-1 for the signature.
		{"a SHA-256 digestAlgorithm", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].digestAlg = digSHA256
			return m
		}, "SM2-1 goes with sm3"},
		{"SM3 with other parameters", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].digestAlg = testAlg{oidSM3, derOf(oidGBData)}
			return m
		}, "parameters must be absent or NULL"},
		{"the output-length SM3 identifier of the standard's example", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sis[0].digestAlg = testAlg{asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 401, 1}, asn1.NullBytes}
			return m
		}, ""},
		{"SM2-with-SM3 as the signature algorithm", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].sigAlg = algSM2WithSM3
			return m
		}, "unsupported signature algorithm"},
		{"SM2-1 with other parameters", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].sigAlg = testAlg{oidSM2, derOf(oidGBData)}
			return m
		}, "parameters must be absent or NULL"},

		// GB/T 35276 §7.3: the value is an SM2Signature, not R || S.
		{"R || S as the signature value", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sis[0].sign = sm2SignRaw(p.leafKey)
			return m
		}, "sm2 verification failed"},
		{"a flipped signature", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].sign = func(message []byte) []byte {
				sig := sm2Sign(p.leafKey)(message)
				sig[len(sig)-1] ^= 1
				return sig
			}
			return m
		}, "sm2 verification failed"},

		// The signed attributes are the signer's claim.
		{"a message-digest of other content", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].attrs = attrsContent(testAttrs(sm3, []byte("other content"), oidGBData, nil))
			return m
		}, "does not match the content"},
		{"no message-digest attribute", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].attrs = attrsContent(signedAttributes{{oidContentType, setOf(derOf(oidGBData))}})
			return m
		}, "signed attributes carry"},
		{"a content-type attribute naming another type", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, nil)
			m.sis[0].attrs = attrsContent(testAttrs(sm3, p.content, oidData, nil))
			return m
		}, "does not name the eContentType"},

		// The chain: the caller's SM2 anchors, at the signing time.
		{"no SM2 roots pool", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sm2Roots, m.roots = nil, x509.NewCertPool()
			return m
		}, "nil SM2 roots"},
		{"a root the signer does not chain to", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sm2Roots = p.others
			return m
		}, "validating the signer's SM2 certificate"},
		{"the intermediate left out", func(p *sm2PKI) *message {
			m := p.gb(p.viaInter, p.viaInterKey, gbV2, p.gbAttrs())
			m.certs = [][]byte{p.viaInter.Raw, p.root.Raw}
			return m
		}, "validating the signer's SM2 certificate"},
		{"the expired leaf without a signing time", func(p *sm2PKI) *message {
			return p.gb(p.expired, p.expiredKey, gbV2, p.gbAttrs())
		}, "validating the signer's SM2 certificate"},
		{"the signer named by another serial", func(p *sm2PKI) *message {
			m := p.gb(p.leaf, p.leafKey, gbV2, p.gbAttrs())
			m.sis[0].sid = derTLV(0x30, p.leaf.RawIssuer, derOf(big.NewInt(99)))
			return m
		}, "names no certificate"},
	})
}

// SM2-1 and SM3 are algorithm identifiers like any other: under
// id-signedData the RFC 5652 rules apply, and the chain is still the SM2 one.
func TestVerifyDetachedSM2UnderCMS(t *testing.T) {
	p := loadSM2PKI(t)
	for _, tc := range []struct {
		name    string
		version int
	}{
		{"issuerAndSerialNumber", cmsV1},
		{"the key identifier", cmsV3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := p.cms(p.leaf, p.leafKey, tc.version)
			if tc.version == cmsV3 {
				m.version = cmsV3 // RFC 5652 §5.1
			}
			if err := m.verify(); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
	t.Run("the 2017 edition's version under id-signedData", func(t *testing.T) {
		// RFC 5652 §5.3 has no version 2: the GB/T rule is the content type's.
		err := p.cms(p.leaf, p.leafKey, gbV2).verify()
		if err == nil || !strings.Contains(err.Error(), "RFC 5652 §5.3") {
			t.Fatalf("want the RFC 5652 version rule, got %v", err)
		}
	})
	t.Run("the content-type attribute is a MUST under id-signedData", func(t *testing.T) {
		m := p.cms(p.leaf, p.leafKey, cmsV1)
		attrs := signedAttributes{{oidMessageDigest, setOf(derTLV(0x04, sm3.sum(p.content)))}}
		m.sis[0].attrs = attrsContent(attrs)
		err := m.verify()
		if err == nil || !strings.Contains(err.Error(), "signed attributes carry") {
			t.Fatalf("want the RFC 5652 §5.3 attribute rule, got %v", err)
		}
	})
}

// A message may carry signers of either kind; each chain goes to its own
// pool, and a pool that is not given trusts nobody.
func TestVerifyDetachedMixedSigners(t *testing.T) {
	p, g := loadTestPKI(t), loadSM2PKI(t)
	build := func() *message {
		m := p.valid(p.rsa, true)
		m.certs = append(m.certs, g.leaf.Raw, g.root.Raw)
		m.sis = append(m.sis, spec{
			version: cmsV1, sid: gmIASN(g.leaf), digestAlg: algSM3,
			attrs: attrsContent(testAttrs(sm3, p.content, oidData, nil)), sigAlg: algSM2, sign: sm2Sign(g.leafKey),
		})
		m.sm2Roots = g.roots
		return m
	}
	if err := build().verify(); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	m := build()
	m.sm2Roots = nil
	if err := m.verify(); err == nil || !strings.Contains(err.Error(), "nil SM2 roots") {
		t.Fatalf("want the missing SM2 roots refused, got %v", err)
	}
	m = build()
	m.roots = nil
	if err := m.verify(); err == nil || !strings.Contains(err.Error(), "nil roots") {
		t.Fatalf("want the missing roots refused, got %v", err)
	}
}

// The key behind an identifier has to be of its family.
func TestVerifyDetachedSM2KeyType(t *testing.T) {
	p, g := loadTestPKI(t), loadSM2PKI(t)
	t.Run("SM2-1 under a P-256 key", func(t *testing.T) {
		key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		der := issue(p.root, p.rootKey, must(x509.MarshalPKIXPublicKey(&key.PublicKey)), 11, "ZJDNS CMS Test P-256", [2]time.Time{leafValid, leafExpires}, nil, false)
		m := &message{
			version: cmsV1, contentType: oidSignedData, eContentType: oidData, content: p.content, roots: p.roots,
			certs: [][]byte{der, p.rootDER},
			sis: []spec{{
				version: cmsV1, sid: iasn(must(x509.ParseCertificate(der))), digestAlg: algSM3,
				attrs: attrsContent(testAttrs(sm3, p.content, oidData, nil)), sigAlg: algSM2,
				sign: func(message []byte) []byte { return must(ecdsa.SignASN1(rand.Reader, key, sm3Sum(message))) },
			}},
		}
		err := m.verify()
		if err == nil || !strings.Contains(err.Error(), "not of the signature algorithm's type") {
			t.Fatalf("want the key type refused, got %v", err)
		}
	})
	t.Run("ecdsa-with-SHA256 under an SM2 certificate", func(t *testing.T) {
		m := g.cms(g.leaf, g.leafKey, cmsV1)
		m.sis[0].digestAlg, m.sis[0].sigAlg = digSHA256, algECDSASHA256
		m.sis[0].attrs = attrsContent(testAttrs(sha256, g.content, oidData, nil))
		err := m.verify()
		if err == nil || !strings.Contains(err.Error(), "parsing the signer's certificate") {
			t.Fatalf("want the SM2 certificate refused for a non-SM2 signature, got %v", err)
		}
	})
}

// gmsm writes and reads the 2017 edition; both sides agree on every message.
func TestVerifyDetachedSM2AgreesWithGMSM(t *testing.T) {
	p := loadSM2PKI(t)
	sd := must(pkcs7.NewSMSignedData(p.content))
	if err := sd.AddSignerChain(p.leaf, p.leafKey, []*smx509.Certificate{p.root}, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	sd.Detach()
	der := must(sd.Finish())
	if err := VerifyDetached(der, p.content, Options{SM2Roots: p.roots}); err != nil {
		t.Fatalf("gmsm's message rejected: %v", err)
	}
	if err := VerifyDetached(der, append(p.content, 0), Options{SM2Roots: p.roots}); err == nil {
		t.Fatal("gmsm's message accepted over other content")
	}
	if err := VerifyDetached(der, p.content, Options{}); err == nil {
		t.Fatal("gmsm's message accepted without a pool")
	}

	gmsmVerdict := func(m *message) error {
		p7 := must(pkcs7.Parse(m.der()))
		p7.Content = p.content
		return p7.VerifyWithChain(p.roots)
	}
	if err := gmsmVerdict(p.gb(p.leaf, p.leafKey, gbV1, p.gbAttrs())); err != nil {
		t.Fatalf("gmsm rejected our message: %v", err)
	}
	broken := p.gb(p.leaf, p.leafKey, gbV1, p.gbAttrs())
	broken.sis[0].signature = []byte{1}
	if err := gmsmVerdict(broken); err == nil {
		t.Fatal("gmsm accepted a broken signature")
	}
}

// sm3Sum is SM3 (GB/T 32905-2016 §3.1, the "abc" example).
func TestSM3Sum(t *testing.T) {
	want := []byte{
		0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9, 0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
		0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2, 0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0,
	}
	if got := sm3Sum([]byte("abc")); !bytes.Equal(got, want) {
		t.Fatalf("sm3(\"abc\") = %x", got)
	}
	if got := sm3.sum([]byte("abc")); !bytes.Equal(got, want) {
		t.Fatalf("the sm3 digest kind sums to %x", got)
	}
}

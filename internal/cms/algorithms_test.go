package cms

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	sha256sum "crypto/sha256"
	"crypto/sha3"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"slices"
	"testing"
	"time"
)

// Every family verifies with and without signed attributes.
func TestVerifyDetachedSignatureFamilies(t *testing.T) {
	p := loadTestPKI(t)
	for _, s := range p.all {
		for _, attrs := range []bool{true, false} {
			name := s.name + "/signed-attrs"
			if !attrs {
				name = s.name + "/no-attrs"
			}
			t.Run(name, func(t *testing.T) {
				if err := p.valid(s, attrs).verify(); err != nil {
					t.Fatalf("rejected: %v", err)
				}
			})
		}
	}
}

func TestVerifyDetachedAlgorithmRules(t *testing.T) {
	runCases(t, []verifyCase{
		// Parameters the RFCs leave optional on reception.
		{"rsaEncryption without parameters", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].sigAlg = testAlg{oidRSAEncryption, nil}
			return m
		}, ""},
		{"id-sha256 with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.sha256RSA, sha256, testAlg{digSHA256.oid, asn1.NullBytes}, algSHA256RSA)
		}, ""},
		{"ecdsa-with-SHA256 with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.ecdsa, sha256, digSHA256, testAlg{algECDSASHA256.oid, asn1.NullBytes})
		}, ""},
		{"rsassa-pss with an explicit trailerField of 1", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32), pssTrailer(1))
			return m
		}, ""},
		{"rsassa-pss with the default salt length", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256))
			m.sis[0].sign = pssSignWith(p.leafKey, pssDefaultSaltBytes)
			return m
		}, ""},
		{"id-Ed448 over bare id-shake256 with signed attributes", func(p *testPKI) *message {
			return p.signed(p.ed448, shake256, digShake256, algEd448)
		}, "id-Ed448 goes with"},
		{"id-ml-dsa-44 over sha256", func(p *testPKI) *message { return p.signed(p.ml44, sha256, digSHA256, algML44) }, ""},
		{"id-ml-dsa-44 over shake256", func(p *testPKI) *message { return p.signed(p.ml44, shake256, digShake256, algML44) }, ""},
		{"id-ml-dsa-65 over sha384", func(p *testPKI) *message { return p.signed(p.ml65, sha384, digSHA384, algML65) }, ""},
		{"id-ml-dsa-65 over shake256", func(p *testPKI) *message { return p.signed(p.ml65, shake256, digShake256, algML65) }, ""},
		{"ml-dsa without signed attributes ignores digestAlgorithm", func(p *testPKI) *message {
			m := p.valid(p.ml44, false)
			m.sis[0].digestAlg = digSHA1
			return m
		}, ""},
		{"slh-dsa without signed attributes ignores digestAlgorithm", func(p *testPKI) *message {
			m := p.valid(p.slh, false)
			m.sis[0].digestAlg = digShake256Len
			return m
		}, ""},

		// Unimplemented algorithms are refused by name.
		{"sha1WithRSAEncryption", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].sigAlg = algSHA1RSA
			return m
		}, "unsupported signature algorithm 1.2.840.113549.1.1.5"},
		{"ecdsa-with-SHA1", func(p *testPKI) *message {
			m := p.valid(p.ecdsa, true)
			m.sis[0].sigAlg = testAlg{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}, nil}
			return m
		}, "unsupported signature algorithm 1.2.840.10045.4.1"},
		{"id-sha1 as the digest", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].digestAlg = digSHA1
			return m
		}, "unsupported digest algorithm 1.3.14.3.2.26"},
		{"sha3-256 as the digest", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].digestAlg = digSHA3_256
			return m
		}, "unsupported digest algorithm 2.16.840.1.101.3.4.2.8"},

		// Parameters.
		{"rsaEncryption with INTEGER parameters", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].sigAlg = testAlg{oidRSAEncryption, derOf(1)}
			return m
		}, "parameters must be absent or NULL"},
		{"id-sha256 with INTEGER parameters", func(p *testPKI) *message {
			m := p.valid(p.rsa, true)
			m.sis[0].digestAlg = testAlg{digSHA256.oid, derOf(1)}
			return m
		}, "parameters must be absent or NULL"},
		{"id-shake256 with NULL parameters", func(p *testPKI) *message {
			m := p.valid(p.ed448, false)
			m.sis[0].digestAlg = testAlg{digShake256.oid, asn1.NullBytes}
			return m
		}, "parameters must be absent"},
		{"id-shake128 with NULL parameters", func(p *testPKI) *message {
			m := p.valid(p.shakeSlh, true)
			m.sis[0].digestAlg = testAlg{digShake128.oid, asn1.NullBytes}
			return m
		}, "parameters must be absent"},
		{"id-shake256-len at 256 bits", func(p *testPKI) *message {
			m := p.valid(p.ed448, true)
			m.sis[0].digestAlg = digShake256Len256
			return m
		}, "without an output length of 512 bits"},
		{"id-Ed25519 with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.ed25519, sha512, digSHA512, testAlg{oidEd25519, asn1.NullBytes})
		}, "parameters must be absent"},
		{"id-Ed448 with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.ed448, shake256, digShake256Len, testAlg{oidEd448, asn1.NullBytes})
		}, "parameters must be absent"},
		{"id-ml-dsa-44 with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.ml44, sha512, digSHA512, testAlg{algML44.oid, asn1.NullBytes})
		}, "parameters must be absent"},
		{"id-slh-dsa with NULL parameters", func(p *testPKI) *message {
			return p.signed(p.slh, sha256, digSHA256, testAlg{algSLH128s.oid, asn1.NullBytes})
		}, "parameters must be absent"},
		{"ecdsa-with-SHA256 with INTEGER parameters", func(p *testPKI) *message {
			return p.signed(p.ecdsa, sha256, digSHA256, testAlg{algECDSASHA256.oid, derOf(1)})
		}, "parameters must be absent or NULL"},

		// The identifier and digestAlgorithm have to agree.
		{"sha256WithRSAEncryption over sha384", func(p *testPKI) *message {
			return p.signed(p.sha256RSA, sha384, digSHA384, algSHA256RSA)
		}, "names sha256, the digestAlgorithm names sha384"},
		{"ecdsa-with-SHA256 over sha384", func(p *testPKI) *message {
			return p.signed(p.ecdsa, sha384, digSHA384, algECDSASHA256)
		}, "names sha256, the digestAlgorithm names sha384"},
		{"id-Ed25519 over sha256", func(p *testPKI) *message {
			return p.signed(p.ed25519, sha256, digSHA256, algEd25519)
		}, "id-Ed25519 goes with sha512, not sha256"},
		{"id-Ed25519 over sha256 without signed attributes", func(p *testPKI) *message {
			m := p.valid(p.ed25519, false)
			m.sis[0].digestAlg = digSHA256
			return m
		}, "id-Ed25519 goes with sha512, not sha256"},
		{"id-Ed448 over sha512", func(p *testPKI) *message {
			return p.signed(p.ed448, sha512, digSHA512, algEd448)
		}, "id-Ed448 goes with"},
		{"id-Ed448 over id-shake256-len without signed attributes", func(p *testPKI) *message {
			m := p.valid(p.ed448, false)
			m.sis[0].digestAlg = digShake256Len
			return m
		}, "id-Ed448 goes with"},
		{"id-ml-dsa-44 over sha224", func(p *testPKI) *message {
			return p.signed(p.ml44, sha224, digSHA224, algML44)
		}, "at least 256 bits, not sha224"},
		{"id-ml-dsa-65 over sha256", func(p *testPKI) *message {
			return p.signed(p.ml65, sha256, digSHA256, algML65)
		}, "at least 384 bits, not sha256"},
		{"id-slh-dsa-sha2-128s over sha512", func(p *testPKI) *message {
			return p.signed(p.slh, sha512, digSHA512, algSLH128s)
		}, "goes with sha256, not sha512"},
		{"id-slh-dsa-shake-128s over shake256", func(p *testPKI) *message {
			return p.signed(p.shakeSlh, shake256, digShake256, algSLHShake128s)
		}, "goes with shake128, not shake256"},

		// The key has to be the algorithm's.
		{"id-ml-dsa-44 under an id-ml-dsa-65 key", func(p *testPKI) *message {
			m := p.valid(p.ml65, true)
			m.sis[0].sigAlg = algML44
			return m
		}, "not of the signature algorithm's type"},
		{"id-slh-dsa-shake-128s under a sha2-128s key", func(p *testPKI) *message {
			return p.signed(p.slh, shake128, digShake128, algSLHShake128s)
		}, "not of the signature algorithm's type"},
		{"rsaEncryption under an ecdsa key", func(p *testPKI) *message {
			return p.signed(p.ecdsa, sha256, digSHA256, algRSAEnc)
		}, "not of the signature algorithm's type"},
		{"ecdsa-with-SHA256 under an rsa key", func(p *testPKI) *message {
			return p.signed(p.rsa, sha256, digSHA256, algECDSASHA256)
		}, "not of the signature algorithm's type"},
		{"id-Ed25519 under an rsa key", func(p *testPKI) *message {
			return p.signed(p.rsa, sha512, digSHA512, algEd25519)
		}, "not of the signature algorithm's type"},

		// RSASSA-PSS parameters (RFC 4056).
		{"rsassa-pss without parameters", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = testAlg{oidRSASSAPSS, nil}
			return m
		}, "without RSASSA-PSS-params"},
		{"rsassa-pss with NULL parameters", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = testAlg{oidRSASSAPSS, asn1.NullBytes}
			return m
		}, "without RSASSA-PSS-params"},
		{"rsassa-pss without a hashAlgorithm", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssMGF(digSHA256), pssSalt(32))
			return m
		}, "not the digestAlgorithm sha256"},
		{"rsassa-pss hashing sha384", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA384), pssMGF(digSHA384), pssSalt(32))
			return m
		}, "not the digestAlgorithm sha256"},
		{"rsassa-pss with mgf1 over sha384", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA384), pssSalt(32))
			return m
		}, "mgf1 must run over the digestAlgorithm sha256"},
		{"rsassa-pss without a maskGenAlgorithm", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssSalt(32))
			return m
		}, "mgf1 must run over the digestAlgorithm sha256"},
		{"rsassa-pss with another mask generation function", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), derTLV(0xA1, digSHA256.der()), pssSalt(32))
			return m
		}, "maskGenAlgorithm must be mgf1"},
		{"rsassa-pss with trailerField 2", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32), pssTrailer(2))
			return m
		}, "trailerField must be 1"},
		{"rsassa-pss with a salt length the signature does not use", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(33))
			return m
		}, "verifying the signature"},
		{"rsassa-pss over shake256", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].digestAlg = digShake256
			return m
		}, "rsassa-pss over shake256 is not supported"},
		{"rsassa-pss with an empty salt", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(0))
			m.sis[0].sign = func(msg []byte) []byte { return pssSignEmptySalt(p.leafKey, msg) }
			return m
		}, ""},
		{"rsassa-pss declaring an empty salt over a salted signature", func(p *testPKI) *message {
			m := p.valid(p.pss, true)
			m.sis[0].sigAlg = pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(0))
			return m
		}, "verifying the signature"},

		// An id-RSASSA-PSS subject public key (RFC 4056 §2.1, §3).
		{"an rsassa-pss key with matching parameters", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(20)).params), true)
		}, ""},
		{"an rsassa-pss key without parameters", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(nil), true)
		}, ""},
		{"an rsassa-pss key under a pkcs#1 v1.5 signature", func(p *testPKI) *message {
			m := p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(20)).params), true)
			m.sis[0].sigAlg, m.sis[0].sign = algRSAEnc, pkcs1Sign(p.leafKey)
			return m
		}, ""},
		{"an rsassa-pss key hashing sha384", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA384), pssMGF(digSHA384), pssSalt(20)).params), true)
		}, "hashAlgorithm is not the signer key's"},
		{"an rsassa-pss key with mgf1 over sha384", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA256), pssMGF(digSHA384), pssSalt(20)).params), true)
		}, "maskGenAlgorithm is not the signer key's"},
		{"a signature salt shorter than the key's", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(33)).params), true)
		}, "saltLength is shorter than the signer key's"},
		{"an rsassa-pss key with trailerField 2", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(20), pssTrailer(2)).params), true)
		}, "trailerField is not the signer key's"},
		{"an rsassa-pss key with parameters that are not RSASSA-PSS-params", func(p *testPKI) *message {
			return p.valid(p.pssKeySigner(derOf(1)), true)
		}, "the signer's rsassa-pss key"},
		{"rsassa-pss under an id-Ed25519 key", func(p *testPKI) *message {
			return p.signed(p.ed25519, sha256, digSHA256, pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32)))
		}, "not of the signature algorithm's type"},
		{"rsassa-pss under an id-Ed448 key", func(p *testPKI) *message {
			return p.signed(p.ed448, sha256, digSHA256, pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32)))
		}, "not of the signature algorithm's type"},
	})
}

// pssSignWith is RSASSA-PSS over the SHA-256 of message with the given salt.
func pssSignWith(key *rsa.PrivateKey, salt int) func([]byte) []byte {
	return func(message []byte) []byte {
		sum := sha256sum.Sum256(message)
		return must(rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:],
			&rsa.PSSOptions{SaltLength: salt, Hash: crypto.SHA256}))
	}
}

// pssSignEmptySalt is RSASSA-PSS over the SHA-256 of message with a salt of
// exactly no bytes.  rsa.SignPSS cannot produce one — it reads a salt
// length of 0 as "as long as fits" — so the encoded message is built by
// hand (RFC 8017 §9.1.1) and the private operation is applied to it.
func pssSignEmptySalt(key *rsa.PrivateKey, message []byte) []byte {
	sum := sha256sum.Sum256(message)
	emBits := key.N.BitLen() - 1
	emLen := (emBits + 7) / 8
	h := crypto.SHA256.New()
	_, _ = h.Write(make([]byte, 8)) // M' = 0x00×8 ‖ mHash ‖ salt
	_, _ = h.Write(sum[:])
	digest := h.Sum(nil)
	db := make([]byte, emLen-len(digest)-1) // PS ‖ 0x01 ‖ (no salt)
	db[len(db)-1] = 0x01
	mask := mgf1(digest, len(db), crypto.SHA256)
	for i := range db {
		db[i] ^= mask[i]
	}
	db[0] &= byte(0xff) >> (8*emLen - emBits)
	sig := new(big.Int).SetBytes(slices.Concat(db, digest, []byte{0xbc}))
	sig.Exp(sig, key.D, key.N)
	return sig.FillBytes(make([]byte, emLen))
}

// pssKeySigner is an RSASSA-PSS signer whose certificate carries an
// id-RSASSA-PSS key — the RSA leaf key under the given RSASSA-PSS-params,
// nil for none — and whose signature is p.valid's, salt 32.
func (p *testPKI) pssKeySigner(keyParams []byte) *testSigner {
	pkcs1 := x509.MarshalPKCS1PublicKey(&p.leafKey.PublicKey)
	spkiDER := derTLV(0x30,
		derTLV(0x30, derOf(oidRSASSAPSS), keyParams),
		derTLV(0x03, append([]byte{0x00}, pkcs1...)))
	leafDER := issue(p.root, p.rootKey, spkiDER, 90, "ZJDNS CMS Test rsassa-pss key",
		[2]time.Time{leafValid, leafExpires}, nil, false)
	return &testSigner{
		name: "rsassa-pss key", leaf: must(x509.ParseCertificate(leafDER)), leafDER: leafDER,
		sigAlg:  pssAlg(pssHash(digSHA256), pssMGF(digSHA256), pssSalt(32)),
		digAlgs: [2]testAlg{digSHA256, digSHA256}, digest: sha256, sign: pssSignWith(p.leafKey, 32),
	}
}

func TestParseTime(t *testing.T) {
	utc := func(y int, m time.Month, d, hh, mm, ss int) time.Time {
		return time.Date(y, m, d, hh, mm, ss, 0, time.UTC)
	}
	cases := []struct {
		name    string
		text    string
		tag     int
		want    time.Time
		wantErr bool
	}{
		{"UTCTime in 1999", "991231235959Z", asn1.TagUTCTime, utc(1999, time.December, 31, 23, 59, 59), false},
		{"UTCTime in 2000", "000101000000Z", asn1.TagUTCTime, utc(2000, time.January, 1, 0, 0, 0), false},
		{"UTCTime in 2049", "491231235959Z", asn1.TagUTCTime, utc(2049, time.December, 31, 23, 59, 59), false},
		{"UTCTime in 1950", "500101000000Z", asn1.TagUTCTime, utc(1950, time.January, 1, 0, 0, 0), false},
		{"GeneralizedTime in 2050", "20500101000000Z", asn1.TagGeneralizedTime, utc(2050, time.January, 1, 0, 0, 0), false},
		{"GeneralizedTime without seconds", "202006011200Z", asn1.TagGeneralizedTime, time.Time{}, true},
		{"GeneralizedTime with fractional seconds", "20200601120000.5Z", asn1.TagGeneralizedTime, time.Time{}, true},
		{"GeneralizedTime with an offset", "20200601120000+0800", asn1.TagGeneralizedTime, time.Time{}, true},
		{"UTCTime without seconds", "2006011200Z", asn1.TagUTCTime, time.Time{}, true},
		{"UTCTime with an offset", "200601121200+0800", asn1.TagUTCTime, time.Time{}, true},
		{"an impossible date", "20061301120000Z", asn1.TagUTCTime, time.Time{}, true},
		{"a non-digit year", "ab06120000Z", asn1.TagUTCTime, time.Time{}, true},
		{"not a time at all", "20200601120000Z", asn1.TagUTF8String, time.Time{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseTime(asn1.RawValue{Class: asn1.ClassUniversal, Tag: tc.tag, Bytes: []byte(tc.text)})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parsed %s", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(tc.want) || got.Location() != time.UTC {
				t.Fatalf("got %s, want %s in UTC", got, tc.want)
			}
		})
	}
}

func TestDigestSum(t *testing.T) {
	content := []byte("abc")
	for d, w := range map[digestKind]int{sha224: 28, sha256: 32, sha384: 48, sha512: 64, shake128: 32, shake256: 64} {
		if got := len(d.sum(nil)); got != w {
			t.Errorf("%s: %d bytes, want %d", d, got, w)
		}
		if got := d.bits(); got != 8*w {
			t.Errorf("%s: %d bits, want %d", d, got, 8*w)
		}
	}
	// The SHA-2 members are the standard library's digests under another name.
	sum256 := sha256sum.Sum256(content)
	sha512Of := crypto.SHA512.New()
	_, _ = sha512Of.Write(content)
	want := map[digestKind][]byte{
		sha256:   sum256[:],
		sha512:   sha512Of.Sum(nil),
		shake128: sha3.SumSHAKE128(content, shake128Bytes),
		shake256: sha3.SumSHAKE256(content, shake256Bytes),
	}
	for d, w := range want {
		if !slices.Equal(d.sum(content), w) {
			t.Errorf("%s: %x, want %x", d, d.sum(content), w)
		}
	}
	if _, ok := shake256.hash(); ok {
		t.Error("shake256 has no crypto.Hash")
	}
	if h, ok := sha384.hash(); !ok || h != crypto.SHA384 {
		t.Errorf("sha384: %v %v, want crypto.SHA384", h, ok)
	}
	for d, w := range map[digestKind]string{sha384: "sha384", shake128: "shake128", digestKind(0): "digest 0"} {
		if d.String() != w {
			t.Errorf("String: %q, want %q", d, w)
		}
	}
}

package dnssec

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
	"zjdns/internal/cms"

	gmsmpkcs7 "github.com/emmansun/gmsm/pkcs7"
	"github.com/emmansun/gmsm/smx509"
)

// The fixtures are the live IANA publication fetched 2026-12-17
// (https://data.iana.org/root-anchors/): the signature is over fixed bytes,
// but the signer certificate "DNSSEC Trust Anchor Verification" expires
// 2029-03-13 — re-fetch both files (and the embedded icannRootCAPEM, if the
// ICANN Root CA itself ever changes) when IANA re-signs.
func loadRootAnchorFixture(t *testing.T) (xml, p7s []byte) {
	t.Helper()
	var err error
	if xml, err = os.ReadFile(filepath.Join("testdata", "root-anchors.xml")); err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	if p7s, err = os.ReadFile(filepath.Join("testdata", "root-anchors.p7s")); err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	return xml, p7s
}

func TestVerifyRootAnchorCMSValid(t *testing.T) {
	xml, p7s := loadRootAnchorFixture(t)
	if err := verifyRootAnchorCMS(xml, p7s); err != nil {
		t.Fatalf("live IANA publication must verify: %v", err)
	}
}

func TestVerifyRootAnchorCMSTamperedXML(t *testing.T) {
	xml, p7s := loadRootAnchorFixture(t)
	// Flip one byte inside the first PublicKey — the digest over the content
	// no longer matches the signed messageDigest attribute.
	tampered := append([]byte(nil), xml...)
	i := bytes.Index(tampered, []byte("AwEAAaz/tAm8"))
	if i < 0 {
		t.Fatal("test assumption broken: KSK-2017 public key marker not found")
	}
	tampered[i] = 'B'
	if err := verifyRootAnchorCMS(tampered, p7s); err == nil {
		t.Fatal("tampered XML must not verify")
	}
}

func TestVerifyRootAnchorCMSParseGarbage(t *testing.T) {
	xml, _ := loadRootAnchorFixture(t)
	if err := verifyRootAnchorCMS(xml, []byte("not a CMS blob")); err == nil {
		t.Fatal("garbage CMS must not verify")
	}
}

func TestVerifyRootAnchorCMSUntrustedSigner(t *testing.T) {
	// The chain check must enforce OUR pool: a perfectly valid signature
	// whose signer chains to some other CA is still rejected.
	xml, p7s := loadRootAnchorFixture(t)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Not ICANN"}, CommonName: "Not ICANN Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		t.Fatal("test assumption broken: generated CA unparsable")
	}
	if err := cms.VerifyDetached(p7s, xml, cms.Options{Roots: pool}); err == nil {
		t.Fatal("signature chaining to an unrelated CA must not verify against the fixture")
	}
}

// TestVerifyRootAnchorCMSAgreesWithGMSM cross-checks the verifier against the
// implementation it replaced, over the live fixture and every single-byte
// flip of it: whatever this verifier accepts, gmsm has to accept too.  The
// reverse is not asserted — gmsm also takes BER and a wider algorithm set.
//
// One region is exempt from the cross-check, the message's copy of the trust
// anchor: the chain is built on the embedded root, never on that copy, so a
// corrupt copy cannot move the verdict — while gmsm's certificate parser
// refuses it before a chain is ever looked at.  Two things are asserted
// there directly instead: the signer's own certificate does not survive a
// single flipped byte, and neither does any cut of the blob.
func TestVerifyRootAnchorCMSAgreesWithGMSM(t *testing.T) {
	xml, p7s := loadRootAnchorFixture(t)
	roots, err := icannRootPool()
	if err != nil {
		t.Fatalf("ICANN root pool: %v", err)
	}
	gmsmRoots := smx509.NewCertPool()
	if !gmsmRoots.AppendCertsFromPEM([]byte(icannRootCAPEM)) {
		t.Fatal("test assumption broken: gmsm cannot read the embedded ICANN Root CA")
	}
	gmsmAccepts := func(blob []byte) bool {
		signed, err := gmsmpkcs7.Parse(blob)
		if err != nil {
			return false
		}
		signed.Content = xml
		return signed.VerifyWithChain(gmsmRoots) == nil
	}
	if !gmsmAccepts(p7s) {
		t.Fatal("test assumption broken: gmsm no longer verifies the fixture")
	}
	parsed, err := gmsmpkcs7.Parse(p7s)
	if err != nil {
		t.Fatalf("parsing fixture with gmsm: %v", err)
	}
	signer := parsed.GetOnlySigner()
	rootBlock, _ := pem.Decode([]byte(icannRootCAPEM))
	if signer == nil || rootBlock == nil {
		t.Fatal("test assumption broken: gmsm sees no single signer, or the embedded root is not PEM")
	}
	rootCopy := bytes.Index(p7s, rootBlock.Bytes)
	signerCopy := bytes.Index(p7s, signer.Raw)
	if rootCopy < 0 || signerCopy < 0 {
		t.Fatal("test assumption broken: the fixture does not carry the root and signer certificates as is")
	}
	inRootCopy := func(i int) bool { return i >= rootCopy && i < rootCopy+len(rootBlock.Bytes) }
	inSignerCopy := func(i int) bool { return i >= signerCopy && i < signerCopy+len(signer.Raw) }

	mutated := make([]byte, len(p7s))
	for i := range p7s {
		copy(mutated, p7s)
		mutated[i] ^= 0xff
		accepted := cms.VerifyDetached(mutated, xml, cms.Options{Roots: roots}) == nil
		switch {
		case inSignerCopy(i):
			if accepted {
				t.Fatalf("byte %d of the signer certificate flipped: verifier accepted", i)
			}
		case !inRootCopy(i) && accepted && !gmsmAccepts(mutated):
			t.Fatalf("byte %d flipped: verifier accepted what gmsm rejects", i)
		}
	}
	for i := range p7s {
		if err := cms.VerifyDetached(p7s[:i], xml, cms.Options{Roots: roots}); err == nil {
			t.Fatalf("blob cut to %d bytes: verifier accepted", i)
		}
	}
}

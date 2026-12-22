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

	"github.com/emmansun/gmsm/pkcs7"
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
	pool := smx509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) {
		t.Fatal("test assumption broken: generated CA unparsable")
	}

	signed, err := pkcs7.Parse(p7s)
	if err != nil {
		t.Fatalf("parsing fixture CMS: %v", err)
	}
	signed.Content = xml
	if err := signed.VerifyWithChain(pool); err == nil {
		t.Fatal("signature chaining to an unrelated CA must not verify against the fixture")
	}
}

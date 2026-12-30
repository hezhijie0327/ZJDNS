package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeTestCAPem mints a self-signed ECDSA P-256 certificate (any
// verifiable PEM certificate exercises the pool parsers — smx509 handles
// the standard algorithm families alongside SM2) and writes it as a PEM
// bundle to a temp file.
func writeTestCAPem(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zjdns-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, bundle, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return path
}

// TestStdClientCAPool pins the happy path and the no-certificates refusal.
func TestStdClientCAPool(t *testing.T) {
	path := writeTestCAPem(t)
	if _, err := StdClientCAPool(path); err != nil {
		t.Fatalf("valid CA bundle rejected: %v", err)
	}

	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write junk file: %v", err)
	}
	if _, err := StdClientCAPool(junk); err == nil {
		t.Fatal("junk bundle accepted by the standard pool")
	}
}

// TestSMClientCAPool pins the smx509 path the TLCP family verifies through.
func TestSMClientCAPool(t *testing.T) {
	path := writeTestCAPem(t)
	if _, err := SMClientCAPool(path); err != nil {
		t.Fatalf("valid CA bundle rejected: %v", err)
	}
}

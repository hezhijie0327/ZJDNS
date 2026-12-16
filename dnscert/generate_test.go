package dnscert

import (
	"bytes"
	"errors"
	"testing"
	"time"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
)

// TestNewCertSerialIsTsStart pins the §5.5 rotation signal: the serial is the
// certificate's ts_start — deterministic per window, monotonic across
// windows — so a client seeing a higher serial switches to the newer
// certificate.  (The reference encrypted-dns-server hardcodes serial 1,
// which carries no rotation information.)
func TestNewCertSerialIsTsStart(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition
	notBefore := now - 3600
	notAfter := now + 3600

	classical, err := rc.NewCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	if classical.Serial != notBefore {
		t.Fatalf("classical Serial = %d, want ts_start %d", classical.Serial, notBefore)
	}
	pq, err := rc.NewPQCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewPQCert: %v", err)
	}
	if pq.Serial != notBefore {
		t.Fatalf("PQ Serial = %d, want ts_start %d", pq.Serial, notBefore)
	}
}

// TestNewCertPairSerialAlignment verifies both certs of a window share the
// same serial (= ts_start) and validity interval, and verify against the
// provider public key.
func TestNewCertPairSerialAlignment(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition
	pair, err := rc.NewCertPair(now-3600, now+3600)
	if err != nil {
		t.Fatalf("NewCertPair: %v", err)
	}
	if pair.Classical.Serial != pair.PQ.Serial {
		t.Fatalf("serial mismatch: classical=%d pq=%d", pair.Classical.Serial, pair.PQ.Serial)
	}
	if pair.Classical.NotBefore != pair.PQ.NotBefore || pair.Classical.NotAfter != pair.PQ.NotAfter {
		t.Fatalf("validity mismatch: classical=[%d,%d] pq=[%d,%d]",
			pair.Classical.NotBefore, pair.Classical.NotAfter, pair.PQ.NotBefore, pair.PQ.NotAfter)
	}

	serverPK, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		t.Fatalf("HexDecodeKey: %v", err)
	}
	for _, cert := range []*dnscryptcrypto.Certificate{pair.Classical, pair.PQ} {
		if !cert.VerifySignature(serverPK) {
			t.Fatalf("%s certificate signature does not verify", cert.ESVersion)
		}
		if !cert.IsDateValid() {
			t.Fatalf("%s certificate window does not include now", cert.ESVersion)
		}
	}
}

// TestNewCertSerialMonotonicAcrossWindows verifies a later window serializes
// a strictly higher serial — the client-side "higher serial wins" selection
// then follows certificate rotation (§5.5).
func TestNewCertSerialMonotonicAcrossWindows(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition

	old, err := rc.NewCert(now-7200, now-3600)
	if err != nil {
		t.Fatalf("NewCert(old): %v", err)
	}
	cur, err := rc.NewCert(now-3600, now+3600)
	if err != nil {
		t.Fatalf("NewCert(current): %v", err)
	}
	if cur.Serial <= old.Serial {
		t.Fatalf("serial not monotonic: old=%d current=%d", old.Serial, cur.Serial)
	}
}

// TestNewPQCertDerivesFromSigningSeed pins the v2 derivation inputs: the PQ
// keypair depends on the provider Ed25519 signing seed and the window start
// only — flipping the classical X25519 secret must not move it, while either
// signing input does.  Independence from classical X25519 compromise is the
// hybrid's threat model; determinism per (identity, window) is what lets a
// restart re-derive the persisted certificate's PQ keys.
func TestNewPQCertDerivesFromSigningSeed(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	otherSigning, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig (second identity): %v", err)
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix timestamps fit uint32 until 2106 — certificate windows are unsigned by protocol definition
	notBefore, notAfter := now-3600, now+3600

	skA, pkA, err := dnscryptcrypto.GenerateRandomKeyPair()
	if err != nil {
		t.Fatalf("GenerateRandomKeyPair (A): %v", err)
	}
	skB, pkB, err := dnscryptcrypto.GenerateRandomKeyPair()
	if err != nil {
		t.Fatalf("GenerateRandomKeyPair (B): %v", err)
	}

	rcA := rc // signing key A, classical secret A
	rcA.ResolverSk = dnscryptcrypto.HexEncodeKey(skA[:])
	rcA.ResolverPk = dnscryptcrypto.HexEncodeKey(pkA[:])
	// Same signing seed, different classical secret: the PQ key must not move.
	rcSameSigning := rc
	rcSameSigning.ResolverSk = dnscryptcrypto.HexEncodeKey(skB[:])
	rcSameSigning.ResolverPk = dnscryptcrypto.HexEncodeKey(pkB[:])
	// Different signing seed, same classical secret as rcA.
	rcOtherSigning := otherSigning
	rcOtherSigning.ResolverSk = rcA.ResolverSk
	rcOtherSigning.ResolverPk = rcA.ResolverPk

	pqA, err := rcA.NewPQCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewPQCert (A): %v", err)
	}
	pqSameSigning, err := rcSameSigning.NewPQCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewPQCert (same signing, other classical): %v", err)
	}
	if !bytes.Equal(pqA.PqPublicKey, pqSameSigning.PqPublicKey) ||
		!bytes.Equal(pqA.PqPrivateKey, pqSameSigning.PqPrivateKey) {
		t.Fatal("the classical X25519 secret must not influence the PQ keypair")
	}

	pqOtherSigning, err := rcOtherSigning.NewPQCert(notBefore, notAfter)
	if err != nil {
		t.Fatalf("NewPQCert (other signing): %v", err)
	}
	if bytes.Equal(pqA.PqPublicKey, pqOtherSigning.PqPublicKey) {
		t.Fatal("a different signing seed must derive a different PQ keypair")
	}

	pqLaterWindow, err := rcA.NewPQCert(notBefore+3600, notAfter+3600)
	if err != nil {
		t.Fatalf("NewPQCert (later window): %v", err)
	}
	if bytes.Equal(pqA.PqPublicKey, pqLaterWindow.PqPublicKey) {
		t.Fatal("a different ts_start must derive a different PQ keypair")
	}
}

// TestNewCertRejectsReservedClientMagic: a resolver public key whose first 8
// bytes are the anonymized-relay magic would make every classical query look
// like a relay frame — the mint refuses it with the cause instead of signing
// a certificate that can never decrypt.
func TestNewCertRejectsReservedClientMagic(t *testing.T) {
	rc, err := GenerateResolverConfig("example.com", nil)
	if err != nil {
		t.Fatalf("GenerateResolverConfig: %v", err)
	}
	pk := make([]byte, dnscryptcrypto.KeySize)
	copy(pk[:dnscryptcrypto.ClientMagicSize], dnscryptcrypto.AnonymizedMagic[:dnscryptcrypto.ClientMagicSize])
	rc.ResolverPk = dnscryptcrypto.HexEncodeKey(pk)
	if _, err := rc.NewCert(1, 2); !errors.Is(err, dnscryptcrypto.ErrClientMagicReserved) {
		t.Fatalf("err = %v, want ErrClientMagicReserved", err)
	}
}

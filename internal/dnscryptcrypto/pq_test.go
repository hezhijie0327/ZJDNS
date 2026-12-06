package dnscryptcrypto

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

// oldV1KeyPair reproduces the REMOVED v1 PQ seed derivation (the reference
// encrypted-dns-server's stateless convenience form) so tests can pin that
// the v2 keys never reproduce from a classical X25519 secret.
func oldV1KeyPair(classicalSk []byte) (pk, sk []byte) {
	input := make([]byte, 0, 19+len(classicalSk))
	input = append(input, "DNSCrypt-PQ-seed-v1"...)
	input = append(input, classicalSk...)
	seed := sha256.Sum256(input)
	sk, pk = xwing.DeriveKeyPairPacked(seed[:])
	return pk, sk
}

// TestDerivePQKeysFromSigningSeed_IndependentOfClassicalSecret pins the
// hybrid's threat model: the PQ keypair must NOT be reproducible from the
// classical X25519 secret — a quantum break of X25519 that recovers the
// classical secret from the public key must leave the PQ component standing.
// The removed v1 derivation failed this for every classical input, including
// the window's real secret and the all-zeros probe.
func TestDerivePQKeysFromSigningSeed_IndependentOfClassicalSecret(t *testing.T) {
	signingSeed := bytes.Repeat([]byte{0xA5}, 32) // provider Ed25519 signing seed
	const tsStart = 1_700_000_000
	pk, _ := DerivePQKeysFromSigningSeed(signingSeed, tsStart)

	for _, tc := range []struct {
		name        string
		classicalSk []byte
	}{
		{"zeros", make([]byte, 32)},
		{"real", bytes.Repeat([]byte{0x5A}, 32)},
	} {
		oldPk, _ := oldV1KeyPair(tc.classicalSk)
		if bytes.Equal(oldPk, pk) {
			t.Fatalf("%s classical secret must not reproduce the PQ public key", tc.name)
		}
	}
}

// TestDerivePQKeysFromSigningSeed_Deterministic pins the restart
// consistency contract: the same (signing seed, ts_start) reproduces the
// same PQ keypair across calls — a server restart re-derives the keys
// matching the persisted certificate — while either input change yields a
// different keypair.
func TestDerivePQKeysFromSigningSeed_Deterministic(t *testing.T) {
	signingSeed := bytes.Repeat([]byte{0x37}, 32)
	const tsStart = 1_700_000_000

	pk, sk := DerivePQKeysFromSigningSeed(signingSeed, tsStart)
	pk2, sk2 := DerivePQKeysFromSigningSeed(signingSeed, tsStart)
	if !bytes.Equal(pk, pk2) || !bytes.Equal(sk, sk2) {
		t.Fatal("same signing seed and ts_start must reproduce the same PQ keypair")
	}

	pk3, _ := DerivePQKeysFromSigningSeed(signingSeed, tsStart+1)
	if bytes.Equal(pk, pk3) {
		t.Fatal("a different ts_start must derive a different PQ keypair")
	}
	pk4, _ := DerivePQKeysFromSigningSeed(bytes.Repeat([]byte{0x38}, 32), tsStart)
	if bytes.Equal(pk, pk4) {
		t.Fatal("a different signing seed must derive a different PQ keypair")
	}
}

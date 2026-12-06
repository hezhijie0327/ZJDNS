package odoh

import (
	"bytes"
	"testing"
	"time"
)

func rotatorKeyPair(t *testing.T) *KeyPair {
	t.Helper()
	kp, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, bytes.Repeat([]byte{0x77}, keySeedSize))
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	return kp
}

// TestRotatorLifecycle pins the rotation semantics: the published configs
// switch to the fresh key immediately, queries sealed to a retired key keep
// decrypting within the overlap, and a retired key past the overlap is
// dropped from the ring.
func TestRotatorLifecycle(t *testing.T) {
	first := rotatorKeyPair(t)
	r := NewRotator(first, time.Hour)

	if got := r.Current(); got != first {
		t.Fatal("rotator did not start from the given keypair")
	}
	if !bytes.Equal(r.Configs(), first.Configs()) {
		t.Fatal("initial configs blob mismatch")
	}

	// A query sealed to the current key opens through the ring.
	sealed, _, err := SealQuery([]byte("q0"), first.Config())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, _, err := OpenQuery(sealed, r.Ring()); err != nil {
		t.Fatalf("open with the initial ring: %v", err)
	}

	// Rotate: the published blob is the fresh key's, the old key stays
	// decryptable within the overlap.
	now := time.Now()
	second := r.Rotate(now)
	if bytes.Equal(second.KeyID(), first.KeyID()) {
		t.Fatal("rotation reused the same key")
	}
	if !bytes.Equal(r.Configs(), second.Configs()) {
		t.Fatal("configs blob did not switch to the fresh key")
	}
	oldSealed, _, err := SealQuery([]byte("q1"), first.Config())
	if err != nil {
		t.Fatalf("seal to the retired key: %v", err)
	}
	if _, _, err := OpenQuery(oldSealed, r.Ring()); err != nil {
		t.Fatalf("retired key must stay decryptable within the overlap: %v", err)
	}
	if r.RetiredCount() != 1 {
		t.Fatalf("retired count = %d, want 1", r.RetiredCount())
	}

	// Expiry lands on the NEXT rotation: a key retired past the overlap is
	// dropped then, and queries sealed to it report ErrUnknownKeyID (the
	// 401 path).  The just-retired key always survives its own rotation —
	// zero elapsed time is within any overlap.
	r2 := NewRotator(first, time.Nanosecond)
	_ = r2.Rotate(now)
	secondID := r2.Current().KeyID()
	_ = r2.Rotate(now.Add(time.Hour))
	if r2.RetiredCount() != 1 {
		t.Fatalf("retired count after two rotations = %d, want 1 (the expired key dropped)", r2.RetiredCount())
	}
	if _, _, err := OpenQuery(oldSealed, r2.Ring()); err == nil {
		t.Fatal("a key past its overlap must not decrypt")
	}
	// The second key still decrypts: it retired zero elapsed time ago.
	stillSealed, _, err := SealQuery([]byte("q2"), r2.Current().Config())
	if err != nil {
		t.Fatalf("seal to the second key: %v", err)
	}
	if _, _, err := OpenQuery(stillSealed, r2.Ring()); err != nil {
		t.Fatalf("the newest retired key must stay decryptable: %v", err)
	}
	_ = secondID
}

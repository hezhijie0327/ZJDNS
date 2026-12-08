// The ephemeral-key seed derivation: one window, one fresh X25519 pair.

package dnscryptcrypto

import (
	"crypto/hkdf"
	"crypto/sha512"
	"fmt"
)

// ephemeralSeedLabel is the domain-separation label of the ephemeral
// X25519 seed derivation (HKDF-SHA-512 info), mirroring pqSeedLabel.
const ephemeralSeedLabel = "DNSCrypt-ephemeral-seed-v1"

// EphemeralSeed derives the 32-byte X25519 seed of one ephemeral key
// window: HKDF-SHA-512 over the identity secret with a fresh nonce as
// the salt — extract-and-expand, the standard KDF for a high-entropy
// key plus a per-window salt.  The derivation is a LOCAL concern (the
// resolver only ever sees the public key, its DH input), so the label
// is free to evolve without wire impact.
func EphemeralSeed(secretKey [KeySize]byte, salt []byte) ([32]byte, error) {
	var seed [32]byte
	sum, err := hkdf.Key(sha512.New, secretKey[:], salt, ephemeralSeedLabel, len(seed))
	if err != nil {
		return seed, fmt.Errorf("ephemeral seed derivation: %w", err)
	}
	copy(seed[:], sum)
	return seed, nil
}

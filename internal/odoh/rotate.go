// Target-key rotation (opt-in): the published keypair is replaced every
// period, while rotated-out keys stay decryptable for the overlap window —
// clients cache the configs blob for up to its Cache-Control lifetime and
// still seal queries to a key they hold; that query must answer, not 401.

package odoh

import (
	"sync"
	"time"
)

// RetiredKey is a rotated-out keypair still within its overlap window.
type RetiredKey struct {
	Pair      *KeyPair
	RetiredAt time.Time
}

// Rotator holds the current target keypair plus the retired keys that are
// still decryptable.  The zero value is not usable; use NewRotator.
type Rotator struct {
	mu      sync.Mutex
	current *KeyPair
	retired []RetiredKey
	overlap time.Duration

	// configs is the ObliviousDoHConfigs blob of the current keypair,
	// rebuilt on every rotation.
	configs []byte
	// ring is the decryptable key ring (current + live retired), rebuilt
	// on every rotation.
	ring *KeyRing
}

// NewRotator starts a rotator from an initial keypair (seed-derived or
// random, per the server's key_seed setting).  overlap is how long a
// rotated-out key stays decryptable.
func NewRotator(current *KeyPair, overlap time.Duration) *Rotator {
	r := &Rotator{current: current, overlap: overlap}
	r.rebuild()
	return r
}

// Rotate replaces the current keypair with a fresh random one and retires
// the old; retired keys past the overlap window are dropped.  Returns the
// new current keypair.
func (r *Rotator) Rotate(now time.Time) *KeyPair {
	fresh, err := NewKeyPair()
	if err != nil {
		// A random keypair cannot fail short of a broken CSPRNG; keep the
		// current key rather than rotating into nothing.
		return r.Current()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.retired = append(r.retired, RetiredKey{Pair: r.current, RetiredAt: now})
	live := r.retired[:0]
	for _, rk := range r.retired {
		if now.Sub(rk.RetiredAt) < r.overlap {
			live = append(live, rk)
		}
	}
	r.retired = live
	r.current = fresh
	r.rebuild()
	return fresh
}

// Current returns the published keypair.
func (r *Rotator) Current() *KeyPair {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

// Configs is the ObliviousDoHConfigs wire blob of the current keypair.
func (r *Rotator) Configs() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.configs
}

// Ring returns the decryptable key ring: the current keypair plus every
// retired one inside the overlap window.
func (r *Rotator) Ring() *KeyRing {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ring
}

// RetiredCount is how many rotated-out keys are still decryptable.
func (r *Rotator) RetiredCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.retired)
}

// rebuild re-derives the cached configs blob and ring.  Callers hold mu.
func (r *Rotator) rebuild() {
	pairs := make([]*KeyPair, 0, len(r.retired)+1)
	pairs = append(pairs, r.current)
	for _, rk := range r.retired {
		pairs = append(pairs, rk.Pair)
	}
	r.ring = NewKeyRing(pairs...)
	r.configs = r.current.Configs()
}

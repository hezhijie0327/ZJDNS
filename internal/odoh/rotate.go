// Target-key rotation (opt-in): the published keypair is replaced every
// period, while rotated-out keys stay decryptable for the overlap window —
// clients cache the configs blob for up to its Cache-Control lifetime and
// still seal queries to a key they hold; that query must answer, not 401.

package odoh

import (
	"sync"
	"sync/atomic"
	"time"
)

// RetiredKey is a rotated-out keypair still within its overlap window.
type RetiredKey struct {
	Pair      *KeyPair
	RetiredAt time.Time
}

// Rotator holds the current target keypair plus the retired keys that are
// still decryptable.  The zero value is not usable; use NewRotator.
//
// The hot-path reads (the decrypt ring for every target query, the configs
// blob for key discovery) are atomic pointer loads — rotation writes run
// every period from a single background tick and publish through the same
// pointers, so readers never take a lock.
type Rotator struct {
	current atomic.Pointer[KeyPair]
	ring    atomic.Pointer[KeyRing]
	// configs is the ObliviousDoHConfigs wire blob of the current keypair,
	// rebuilt on every rotation.
	configs atomic.Pointer[[]byte]

	// mu serializes Rotate: the retired-slice compaction and publication
	// sequence.  Readers never acquire it.
	mu      sync.Mutex
	retired []RetiredKey
	overlap time.Duration
}

// NewRotator starts a rotator from an initial keypair (seed-derived or
// random, per the server's key_seed setting).  overlap is how long a
// rotated-out key stays decryptable.
func NewRotator(current *KeyPair, overlap time.Duration) *Rotator {
	r := &Rotator{retired: []RetiredKey{}, overlap: overlap}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.publish(current)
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
	r.retired = append(r.retired, RetiredKey{Pair: r.current.Load(), RetiredAt: now})
	live := r.retired[:0]
	for _, rk := range r.retired {
		if now.Sub(rk.RetiredAt) < r.overlap {
			live = append(live, rk)
		}
	}
	r.retired = live
	r.publish(fresh)
	return fresh
}

// publish re-derives the cached configs blob and ring and makes the keypair
// visible to readers.  Callers hold mu.
func (r *Rotator) publish(current *KeyPair) {
	pairs := make([]*KeyPair, 0, len(r.retired)+1)
	pairs = append(pairs, current)
	for _, rk := range r.retired {
		pairs = append(pairs, rk.Pair)
	}
	ring := NewKeyRing(pairs...)
	blob := current.Configs()
	r.current.Store(current)
	r.ring.Store(ring)
	r.configs.Store(&blob)
}

// Current returns the published keypair.
func (r *Rotator) Current() *KeyPair {
	return r.current.Load()
}

// Configs is the ObliviousDoHConfigs wire blob of the current keypair.
func (r *Rotator) Configs() []byte {
	if blob := r.configs.Load(); blob != nil {
		return *blob
	}
	return nil
}

// Ring returns the decryptable key ring: the current keypair plus every
// retired one inside the overlap window.
func (r *Rotator) Ring() *KeyRing {
	return r.ring.Load()
}

// RetiredCount is how many rotated-out keys are still decryptable.
func (r *Rotator) RetiredCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.retired)
}

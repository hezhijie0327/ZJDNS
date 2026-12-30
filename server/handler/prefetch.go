package handler

import (
	"strconv"
	"zjdns/config"
	"zjdns/internal/lrumap"
)

// PrefetchCooldown tracks per-cache-key timestamps to rate-limit cache
// prefetch attempts.  A key that was prefetched within the cooldown window
// is skipped.
type PrefetchCooldown struct {
	data *lrumap.Map[string, int64]
}

// NewPrefetchCooldown returns an initialised PrefetchCooldown.
func NewPrefetchCooldown() *PrefetchCooldown {
	return &PrefetchCooldown{
		data: lrumap.New[string, int64](config.DefaultPrefetchCooldownMaxEntries),
	}
}

// ShouldStart reports whether a prefetch may start for the given key.
// If allowed, the current timestamp is recorded and true is returned.
// Subsequent calls with the same key within the cooldown window return false.
// qtype is part of the key: an A prefetch must not suppress a concurrent
// AAAA prefetch for the same name.
//
// The window claim is a CAS loop on the stored timestamp: LoadOrStore-then-
// recheck is not atomic (two goroutines can both observe a stale timestamp
// and both Set — two winners per window), while CompareAndSwap makes the
// re-check-and-record one indivisible step.
func (pc *PrefetchCooldown) ShouldStart(key string, qtype uint16, now, cooldownNanos int64) bool {
	key = key + "|" + strconv.Itoa(int(qtype))
	for {
		last, loaded := pc.data.LoadOrStore(key, now)
		if !loaded {
			return true // we recorded the first timestamp — we own the window
		}
		if now-last < cooldownNanos {
			return false // someone holds the window
		}
		if pc.data.CompareAndSwap(key, last, now) {
			return true // we took the expired window
		}
		// A concurrent claimant raced us — retry against its timestamp.
	}
}

// Len reports the number of tracked keys.
func (pc *PrefetchCooldown) Len() int {
	return pc.data.Len()
}

// Cleanup removes entries that have aged past the cooldown window; capacity
// eviction is the LRU's own (DefaultPrefetchCooldownMaxEntries bounds the
// map, least-recently-checked keys go first).
func (pc *PrefetchCooldown) Cleanup(now, cooldownNanos int64) {
	var expired []string
	pc.data.Range(func(k string, v int64) bool {
		if now-v > cooldownNanos {
			expired = append(expired, k)
		}
		return true
	})
	for _, k := range expired {
		pc.data.Delete(k)
	}
}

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
// LoadOrStore double-checks the recording: a concurrent caller that won the
// race keeps the window closed for this one.
func (pc *PrefetchCooldown) ShouldStart(key string, qtype uint16, now, cooldownNanos int64) bool {
	key = key + "|" + strconv.Itoa(int(qtype))
	if last, ok := pc.data.Get(key); ok && now-last < cooldownNanos {
		return false
	}
	if _, loaded := pc.data.LoadOrStore(key, now); loaded {
		if last, ok := pc.data.Get(key); ok && now-last < cooldownNanos {
			return false
		}
		// The stored timestamp is ours-or-stale beyond the window — take the
		// window and refresh the timestamp.
		pc.data.Set(key, now)
	}
	return true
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

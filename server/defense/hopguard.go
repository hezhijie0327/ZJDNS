package defense

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
)

// HopGuard detects DNS pollution by validating the IP-layer TTL (IPv4) or
// Hop Limit (IPv6) of received response packets. A GFW-injected response
// comes from a different network location than the real server, so its TTL
// will differ.
//
// HopGuard builds a TTL histogram per upstream server during a learning
// phase. After collecting enough samples, it computes an adaptive trust
// threshold from the mode frequency: threshold = max(4, modeCount/4). Only
// TTLs meeting this threshold become trusted baselines. This prevents GFW
// TTLs (which scatter randomly with low repeat counts) from becoming trusted
// while allowing real server TTLs (which cluster tightly with high counts)
// to naturally dominate the trusted set.
//
// Enablement is gated at the call site via UpstreamServer.HopGuard.
type HopGuard struct {
	states *lrumap.Map[string, *serverState] // server IP → learning state
}

// hopView is an immutable read snapshot of the enforcement state.  Feed
// publishes a fresh view under the write lock; Validate/Confident read it
// lock-free — they run once per received packet on the spoofguard collect
// path, so a per-server mutex there serialised every concurrent query to the
// same upstream.
type hopView struct {
	armed   bool
	trusted map[uint8]struct{} // TTLs within ±fluctuation of which pass
}

// serverState tracks TTL observation history for one upstream server.
// mu guards the learning fields (histogram, samples, lastRebuild); the
// enforcement view is published lock-free via view.  rejected is atomic —
// ShouldSampleRejected may run on the read path.
type serverState struct {
	mu            sync.Mutex
	histogram     map[uint8]int // TTL → occurrence count (verified feeds only)
	rejectedHisto map[uint8]int // TTL → count from Validate-rejected samples (merge-capped)
	samples       int           // total verified responses observed (rebuild cadence)
	lastRebuild   int64         // time-based rebuild fallback (log.NowUnixNano())
	rejected      atomic.Int64  // rejection sampling counter (1-in-16 feed of Validate-rejected TTLs)
	view          atomic.Pointer[hopView]
}

const (
	hopGuardFluctuation = 2 // ±TTL tolerance.  Empirically determined from four tested
	// international upstreams — stable single-path connections exhibit ≤±1 variation.
	// Anycast PoPs or load-balanced servers that rewrite TTL may need a wider window;
	// make this configurable per-upstream if false rejections occur in practice.
	hopGuardCacheCapacity = 256 // LRU cache capacity for server states
	hopGuardMinSamples    = 32  // samples needed before arming

	// hopGuardLearnLogEvery throttles the baseline-learning debug log.
	hopGuardLearnLogEvery = 8

	// hopGuardRebuildIntervalNanos is the time-based rebuild fallback in
	// log.NowUnixNano() granularity — precomputed so the per-Feed check does
	// no Duration conversion.
	hopGuardRebuildIntervalNanos = int64(5 * time.Minute)
	// hopGuardRejectionSample: 1-in-16 uniform sampling of Validate-rejected
	// TTLs into the histogram — recovery path for legitimate TTL drift
	// (anycast reroutes) without meaningfully weakening the guard.
	hopGuardRejectionSample = 16
	// hopGuardRejectedMergeDivisor caps a rejected-sourced TTL's merged
	// count at verifiedMode/divisor — the rejected path recovers genuine
	// drift but can never out-count verified traffic.
	hopGuardRejectedMergeDivisor = 4
)

// NewHopGuard creates a HopGuard with LRU cache.
func NewHopGuard() *HopGuard {
	return &HopGuard{
		states: lrumap.NewSharded[string, *serverState](hopGuardCacheCapacity),
	}
}

// Validate checks whether the observed TTL is acceptable for the given server.
// It does NOT record TTLs — learning is handled separately by Feed, which is
// called only after spoofguard confirms the response is clean.
//
// Learning phase: all TTLs pass (insufficient data to judge).
// Enforcement phase: TTL must be within ±fluctuation of any trusted baseline.
func (h *HopGuard) Validate(serverIP string, observed uint8) bool {
	if h == nil || observed == 0 {
		// TTL=0 is invalid at the network layer; passing here avoids
		// rejecting responses due to a locally-misconfigured client.
		return true
	}

	st, ok := h.states.Get(serverIP)
	if !ok {
		// No state yet — first contact with this server.  Feed will
		// create the state when spoofguard accepts the response.
		return true
	}

	v := st.view.Load()
	// Learning phase (no view / not armed): accept all.
	if v == nil || !v.armed {
		return true
	}

	// Enforcement phase: check against trusted baselines.
	if passTrusted(v, observed) {
		return true
	}

	// Evaluate trustedKeys only when debug is on — it sorts and joins the
	// baseline keys on every rejection.
	if log.IsDebug() {
		log.Debugf("UPSTREAM: hopguard reject ttl=%d for %s (trusted: %s)", observed, serverIP, trustedKeys(v))
	}
	return false
}

// Feed records a TTL observation from a response that spoofguard has
// confirmed clean.  Only trusted DNS content is used for TTL learning,
// preventing GFW-injected responses from poisoning the histogram.
func (h *HopGuard) Feed(serverIP string, observed uint8) {
	if h == nil || observed == 0 {
		return
	}

	st, ok := h.states.Get(serverIP)
	if !ok {
		st = &serverState{
			histogram:     make(map[uint8]int, 16),
			rejectedHisto: make(map[uint8]int, 4),
			lastRebuild:   log.NowUnixNano(),
		}
		actual, loaded := h.states.LoadOrStore(serverIP, st)
		if loaded {
			st = actual
		}
	}

	st.mu.Lock()
	defer st.mu.Unlock()

	// Already armed — keep histogram updated for periodic rebuild.
	if v := st.view.Load(); v != nil && v.armed {
		st.histogram[observed]++
		st.samples++
		// Rebuild at most once per Feed: the time-based fallback (for
		// low-traffic upstreams where the sample-based rebuild never fires)
		// and the sample-based rebuild are mutually exclusive — firing
		// both in one call would apply the 3/4 decay twice.
		rebuild := false
		if log.NowUnixNano()-st.lastRebuild > hopGuardRebuildIntervalNanos {
			st.lastRebuild = log.NowUnixNano()
			rebuild = true
		} else if st.samples%hopGuardMinSamples == 0 {
			rebuild = true
		}
		if rebuild {
			rebuildTrusted(st)
			if v := st.view.Load(); v != nil && len(v.trusted) == 0 {
				st.samples = 0
				if log.IsDebug() {
					log.Debugf("UPSTREAM: hopguard disarmed — all TTLs decayed, re-entering learning for %s", serverIP)
				}
			} else if log.IsDebug() {
				log.Debugf("UPSTREAM: hopguard rebuild (%d trusted, threshold=%d) for %s", len(st.view.Load().trusted), trustThreshold(st), serverIP)
			}
		}
		return
	}

	// Learning phase: record and check arming.
	st.histogram[observed]++
	st.samples++
	if st.samples%hopGuardLearnLogEvery == 0 && log.IsDebug() {
		log.Debugf("UPSTREAM: hopguard learning (%d samples, %d TTLs) for %s",
			st.samples, len(st.histogram), serverIP)
	}
	if st.samples%hopGuardMinSamples == 0 { // ≥1 guaranteed — the samples counter starts at 1
		rebuildTrusted(st)
		if v := st.view.Load(); v != nil && v.armed && log.IsDebug() {
			log.Debugf("UPSTREAM: hopguard armed (%d trusted, threshold=%d) for %s",
				len(v.trusted), trustThreshold(st), serverIP)
		}
	}
}

// Confident reports whether hopguard is fully armed for serverIP — the TTL
// baseline is trusted and can be used for rejection decisions.  A nil receiver
// (no HopGuard configured) always returns true — all TTLs are trusted.
func (h *HopGuard) Confident(serverIP string) bool {
	if h == nil {
		return true
	}
	st, ok := h.states.Get(serverIP)
	if !ok {
		return false
	}
	v := st.view.Load()
	return v != nil && v.armed
}

// ShouldSampleRejected counts one Validate-rejected packet and reports
// whether THIS one should be recorded via FeedRejected — uniform 1-in-16
// sampling (the count mutation is part of the contract: the "this one"
// selection depends on it).  Legitimate TTL drift after an anycast reroute
// / PoP shift (which stays outside the ±2 window and is hard-rejected
// while armed) re-enters the histogram this way and can become trusted at
// the next rebuild, instead of locking the server into SERVFAIL with no
// recovery path.  A multi-packet injector still cannot win the mode
// competition: rejected-sourced counts merge at a quarter of the verified
// mode (see rebuildTrusted), so a forged TTL never reaches the
// co-promotion bar while any verified traffic exists.
func (h *HopGuard) ShouldSampleRejected(serverIP string) bool {
	if h == nil {
		return false
	}
	st, ok := h.states.Get(serverIP)
	if !ok {
		return false
	}
	if v := st.view.Load(); v == nil || !v.armed {
		return false // learning phase has no rejections
	}
	return st.rejected.Add(1)%hopGuardRejectionSample == 0
}

// modeTTLMap returns the histogram's most frequent TTL (0 if empty).
func modeTTLMap(histogram map[uint8]int) uint8 {
	var mode uint8
	maxCount := 0
	for ttl, count := range histogram {
		if count > maxCount || (count == maxCount && ttl < mode) {
			mode = ttl
			maxCount = count
		}
	}
	return mode
}

// trustThreshold computes the adaptive min-trust threshold: max(4, modeCount/4).
// This binds the trust bar to the dominant TTL's frequency, preventing
// low-repeat GFW TTLs from becoming trusted while the mode (the real server's
// most common TTL) always passes.
func trustThreshold(st *serverState) int { return trustThresholdMap(st.histogram) }

// trustThresholdMap is trustThreshold over an explicit histogram.
func trustThresholdMap(histogram map[uint8]int) int {
	maxCount := 0
	for _, count := range histogram {
		if count > maxCount {
			maxCount = count
		}
	}
	// Integer division: mode/4 (floor), clamped to at least 4.
	// Floor=4 blocks GFW TTLs that repeat 2-3 times (observed on all
	// four tested international upstreams).
	threshold := max(maxCount/4, 4)
	return threshold
}

// passTrusted returns true if observed is within ±fluctuation of any trusted TTL.
func passTrusted(v *hopView, observed uint8) bool {
	for ttl := range v.trusted {
		lo := int(ttl) - hopGuardFluctuation
		hi := int(ttl) + hopGuardFluctuation
		if lo < 1 {
			lo = 1
		}
		if hi > 255 {
			hi = 255
		}
		if int(observed) >= lo && int(observed) <= hi {
			return true
		}
	}
	return false
}

// trustedKeys returns a sorted comma-separated list of trusted TTL values
// for debug logging (e.g. "100,95").
func trustedKeys(v *hopView) string {
	if len(v.trusted) == 0 {
		return "none"
	}
	keys := make([]int, 0, len(v.trusted))
	for ttl := range v.trusted {
		keys = append(keys, int(ttl))
	}
	slices.Sort(keys)
	var b strings.Builder
	for i, ttl := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(ttl))
	}
	return b.String()
}

// FeedRejected records a TTL sample that Validate rejected.  Rejected
// samples live in a separate histogram: they never drive the rebuild
// cadence (an injector must not be able to accelerate decay of the
// verified baseline) and rebuildTrusted merges them at a quarter of the
// verified mode, so a forged TTL cannot out-count verified traffic.
func (h *HopGuard) FeedRejected(serverIP string, observed uint8) {
	if h == nil || observed == 0 {
		return
	}
	st, ok := h.states.Get(serverIP)
	if !ok {
		return // rejection sampling only runs when armed — a state exists
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.rejectedHisto[observed]++
	// Time-based rebuild fallback only — never the samples%N cadence, so a
	// rejected-packet flood cannot accelerate the 3/4 decay of the
	// verified baseline.  Without this a full drift (zero surviving
	// verified feeds) would never rebuild and the guard would lock the
	// server out forever.
	if log.NowUnixNano()-st.lastRebuild > hopGuardRebuildIntervalNanos {
		st.lastRebuild = log.NowUnixNano()
		rebuildTrusted(st)
		// A disarm through the rejected-path rebuild re-enters learning —
		// reset the sample cadence counter like Feed's own disarm does, or
		// the first arming rebuild waits on a stale count.
		if v := st.view.Load(); v != nil && len(v.trusted) == 0 {
			st.samples = 0
		}
	}
}

// rebuildTrusted promotes TTLs meeting the adaptive threshold to the trusted set.
// Applies a 3/4 decay to all histogram counts before computing the threshold,
// so stale TTLs naturally lose influence and new TTLs can become trusted after
// routing changes (anycast reroute, PoP change).
func rebuildTrusted(st *serverState) {
	// Decay: multiply all counts by 3/4 so stale TTLs fade out.
	// Capped at 1 — entries with count=1 are removed entirely.
	for ttl, count := range st.histogram {
		newCount := count * 3 / 4
		if newCount <= 0 {
			delete(st.histogram, ttl)
		} else {
			st.histogram[ttl] = newCount
		}
	}
	for ttl, count := range st.rejectedHisto {
		newCount := count * 3 / 4
		if newCount <= 0 {
			delete(st.rejectedHisto, ttl)
		} else {
			st.rejectedHisto[ttl] = newCount
		}
	}
	// Merge rejected-sourced counts into a throwaway copy (never back into
	// the verified histogram — a rejected contribution must not compound
	// into the next cycle's verified mode), capped at a quarter of the
	// verified mode: a rejected TTL can never reach the co-promotion bar
	// (half the mode) while verified traffic exists, so an injector
	// flooding rejected packets cannot capture the baseline — yet genuine
	// drift (a reroute's real TTL, sampled 1-in-16) keeps a recovery path
	// once the old mode decays.
	merged := make(map[uint8]int, len(st.histogram)+len(st.rejectedHisto))
	maps.Copy(merged, st.histogram)
	verifiedMode := 0
	for _, count := range st.histogram {
		if count > verifiedMode {
			verifiedMode = count
		}
	}
	if allow := verifiedMode / hopGuardRejectedMergeDivisor; allow > 0 {
		for ttl, count := range st.rejectedHisto {
			if count > allow {
				count = allow
			}
			merged[ttl] += count
		}
	}
	// Recompute threshold from the merged histogram.  Only TTLs meeting
	// the confidence threshold are promoted; values at least half the mode
	// are co-promoted so a stable bimodal baseline converges instead of
	// thrashing.
	threshold := trustThresholdMap(merged)
	mode := modeTTLMap(merged)
	trusted := make(map[uint8]struct{}, len(merged)/2+1)
	if mode > 0 {
		trusted[mode] = struct{}{}
	}
	for ttl, count := range merged {
		if ttl != mode && count >= threshold && count >= merged[mode]/2 {
			trusted[ttl] = struct{}{}
		}
	}
	// Publish an immutable view — Validate/Confident read it lock-free.
	st.view.Store(&hopView{armed: len(trusted) > 0, trusted: trusted})
}

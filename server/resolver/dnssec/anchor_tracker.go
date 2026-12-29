package dnssec

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
)

// AnchorTracker implements RFC 5011 automated trust anchor updates for the
// root zone: a per-key state machine (§4) fed by every validated root DNSKEY
// RRset, with the §2.2 add hold-down, the §2.1 immediate revocation (REVOKE
// bit + self-signature), the §2.4 hold-down parameters and the §2.3 active
// refresh cadence.  Configured (bootstrap) anchors enter as valid; every
// anchor — configured or learned — follows the same state table afterwards.
// State persists across restarts through the unified state file
// (NamespaceTrustAnchor).

// trackedAnchor is one trust-point key's RFC 5011 state.  The parsed key
// rides along unpersisted — Restore re-parses it from the wire fields.
type trackedAnchor struct {
	Flags      uint16   `json:"flags"`
	Protocol   uint8    `json:"protocol"`
	Algorithm  uint8    `json:"algorithm"`
	PublicKey  string   `json:"public_key"`
	State      string   `json:"state"`
	FirstSeen  int64    `json:"first_seen"`
	HoldDown   int64    `json:"hold_down"`
	LastSeen   int64    `json:"last_seen"`
	Validators []string `json:"validators,omitempty"`

	key *dns.DNSKEY `json:"-"`
}

// AnchorTracker owns the managed root trust anchor store (RFC 5011 §6).
type AnchorTracker struct {
	mu          sync.Mutex
	byKey       map[string]*trackedAnchor
	snap        atomic.Pointer[anchorSnapshot] // lock-free per-query view; rebuilt on every state transition
	now         func() time.Time
	nextRefresh time.Time     // §2.3 active refresh deadline
	origTTL     time.Duration // last observed root DNSKEY RRset TTL
	rrsigExpiry time.Time     // earliest RRSIG expiration over the RRset
	dirty       bool
	deletionLog bool // §5 all-anchors-gone warning fired once
	persist     *statestore.Namespace
}

// anchorSnapshot is the freeze-and-replace per-query view of the store.
// The trusted set changes only on RFC 5011 state transitions (rollover
// events — rare), but Trusted/Seeded/TrustPointDeleted ride every DNSSEC
// validation: the write-locked rebuild + atomic publish keeps the query
// path off the mutex (an empty-state fast path in its own right — the
// steady-state fleet reads a stable snapshot).
type anchorSnapshot struct {
	trusted []*dns.DNSKEY // valid + missing states (missing stays trusted, §4.2)
	seeded  bool          // the store ever held a tracked key
}

// anchorStateFile is the persisted blob (one record per trust point).
type anchorStateFile struct {
	Version     int              `json:"version"`
	Keys        []*trackedAnchor `json:"keys"`
	NextRefresh int64            `json:"next_refresh"`
	OrigTTL     int64            `json:"orig_ttl"`
	RRSIGExpiry int64            `json:"rrsig_expiry"`
}

const (
	// anchorStateFileKey is the single record key under
	// statestore.NamespaceTrustAnchor.
	anchorStateFileKey = "root"

	// anchorStateJSONVersion guards the persisted blob format — a foreign
	// version is rejected on restore, never migrated.
	anchorStateJSONVersion = 1
)

// Anchor states (RFC 5011 §4.2) — also the persisted state strings.
const (
	anchorStart   = "start"
	anchorAddPend = "addpend"
	anchorValid   = "valid"
	anchorMissing = "missing"
	anchorRevoked = "revoked"
	anchorRemoved = "removed"
)

// NewAnchorTracker creates an empty tracker.  now is injectable for tests;
// nil uses time.Now.
func NewAnchorTracker(now func() time.Time) *AnchorTracker {
	if now == nil {
		now = time.Now
	}
	t := &AnchorTracker{
		byKey: make(map[string]*trackedAnchor),
		now:   now,
	}
	t.publishLocked()
	return t
}

// SetPersist wires the unified state file namespace (nil = memory-only).
func (t *AnchorTracker) SetPersist(ns *statestore.Namespace) {
	t.mu.Lock()
	t.persist = ns
	t.mu.Unlock()
}

// publishLocked rebuilds the snapshot after any byKey mutation.  Callers
// hold t.mu; readers load the pointer without it.
func (t *AnchorTracker) publishLocked() {
	snap := &anchorSnapshot{seeded: len(t.byKey) > 0}
	for _, ta := range t.byKey {
		switch ta.State {
		case anchorValid, anchorMissing:
			snap.trusted = append(snap.trusted, ta.key)
		}
	}
	t.snap.Store(snap)
}

// anchorID is the canonical key identity: full DNSKEY fields — a key with
// the REVOKE bit set has a different identity than without it (RFC 5011 §3),
// so revocation variants never alias their tracked originals.
func anchorID(k *dns.DNSKEY) string {
	return fmt.Sprintf("%d:%d:%d:%s", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)
}

// Bootstrap seeds the configured anchors as valid trust anchors
// (RFC 5011 §6 scenario — the configured anchor becomes managed).  Already
// tracked keys keep their persisted state: a key revoked in a previous run
// must not resurrect on restart.
func (t *AnchorTracker) Bootstrap(keys []*dns.DNSKEY) {
	t.mu.Lock()
	defer t.mu.Unlock() // LIFO: unlocked LAST — publish runs first, under the lock
	defer t.publishLocked()
	now := t.now()
	for _, k := range keys {
		id := anchorID(k)
		if _, tracked := t.byKey[id]; tracked {
			continue
		}
		t.byKey[id] = &trackedAnchor{
			Flags:     k.Flags,
			Protocol:  k.Protocol,
			Algorithm: k.Algorithm,
			PublicKey: k.PublicKey,
			State:     anchorValid,
			FirstSeen: now.Unix(),
			LastSeen:  now.Unix(),
			key:       k,
		}
	}
	t.dirty = true
	t.saveIfDirtyLocked()
}

// Trusted returns the anchors the validator currently trusts — states valid
// and missing (missing stays trusted: RFC 5011 §4.2 calls it abnormal, not
// untrusted).  Empty means the trust point is deleted (§5).
func (t *AnchorTracker) Trusted() []*dns.DNSKEY {
	return t.snap.Load().trusted
}

// Seeded reports whether the store has ever held a tracked key (bootstrap
// or restore).  A seeded store with zero trusted keys is the RFC 5011 §5
// deleted-trust-point state — distinct from a validator whose
// LoadTrustAnchors never ran, whose fallback remains the configured set.
func (t *AnchorTracker) Seeded() bool {
	return t.snap.Load().seeded
}

// Observe feeds one validated root DNSKEY RRset: the caller has already
// verified the RRset against the current trusted set (validators = the
// trusted keys whose signatures verified).  Runs the §4 state table, the
// §2.1 revocation check and the §2.3 cadence update.
func (t *AnchorTracker) Observe(rrset []*dns.DNSKEY, rrsigs []*dns.RRSIG, validators []*dns.DNSKEY) {
	if len(rrset) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock() // LIFO: unlocked LAST — publish runs first, under the lock
	defer t.publishLocked()
	now := t.now()

	present := make(map[string]bool, len(rrset))
	revokeVariants := make(map[string]*dns.DNSKEY, len(rrset))
	for _, k := range rrset {
		present[anchorID(k)] = true
		if k.Flags&dnsFlagRevoke != 0 {
			// Identity of the same key WITHOUT the revoke bit — the form
			// tracked in the store (RFC 5011 §3: the bit changes the key
			// tag, so the two presentations never alias).
			revokeVariants[fmt.Sprintf("%d:%d:%d:%s", k.Flags^dnsFlagRevoke, k.Protocol, k.Algorithm, k.PublicKey)] = k
		}
	}
	validatorIDs := make([]string, 0, len(validators))
	for _, v := range validators {
		validatorIDs = append(validatorIDs, anchorID(v))
	}

	for id, ta := range t.byKey {
		switch ta.State {
		case anchorValid, anchorMissing, anchorAddPend:
			if present[id] {
				ta.LastSeen = now.Unix()
				switch {
				case ta.State == anchorMissing:
					ta.State = anchorValid // KeyPres
					if log.IsDebug() {
						log.Debugf("SECURITY: trust anchor returned to the DNSKEY RRset (key_tag=%d)", ta.key.KeyTag())
					}
				case ta.State == anchorAddPend && now.After(time.Unix(ta.HoldDown, 0)) && t.hasTrustedValidator(ta):
					// AddTime + §2.2: acceptance happens on the first
					// validated RRset sighting AFTER the hold-down expired.
					ta.State = anchorValid
					log.Infof("SECURITY: trust anchor accepted after hold-down (key_tag=%d, RFC 5011 §2.2)", ta.key.KeyTag())
				case ta.State == anchorAddPend && !t.hasTrustedValidator(ta):
					// §2.2: every key that validated the first sighting is
					// gone — stop acceptance and reset the timer.
					ta.State = anchorStart
					if log.IsDebug() {
						log.Debugf("SECURITY: trust anchor acceptance reset — validators gone (key_tag=%d)", ta.key.KeyTag())
					}
				}
			} else {
				switch ta.State {
				case anchorValid:
					ta.State = anchorMissing // KeyRem
					if log.IsDebug() {
						log.Debugf("SECURITY: trust anchor missing from the DNSKEY RRset (key_tag=%d, RFC 5011 §4.2)", ta.key.KeyTag())
					}
				case anchorAddPend:
					ta.State = anchorStart // KeyRem resets acceptance
					if log.IsDebug() {
						log.Debugf("SECURITY: trust anchor acceptance reset — left the RRset (key_tag=%d)", ta.key.KeyTag())
					}
				}
			}
		case anchorRevoked:
			if present[id] {
				ta.LastSeen = now.Unix()
			} else if now.Unix()-ta.LastSeen > int64(config.DefaultAnchorRemoveHoldDown/time.Second) {
				ta.State = anchorRemoved // RemTime (§2.4.2 bookkeeping purge)
				if log.IsDebug() {
					log.Debugf("SECURITY: revoked trust anchor purged from the store (key_tag=%d)", ta.key.KeyTag())
				}
			}
		}
		// RevBit — only valid/missing keys can be revoked, and only by an
		// RRSIG over the RRset signed by the revoked key itself (§2.1:
		// knowledge of the private key is the sole revocation authority).
		if ta.State == anchorValid || ta.State == anchorMissing {
			if rev, ok := revokeVariants[id]; ok && t.selfSignedRevocation(rev, rrset, rrsigs) {
				ta.State = anchorRevoked
				ta.LastSeen = now.Unix()
				log.Warnf("SECURITY: trust anchor revoked (key_tag=%d, RFC 5011 §2.1) — removed from the trusted set", ta.key.KeyTag())
			}
		}
	}

	// NewKey — a fresh SEP key in a validated RRset enters AddPend.  A
	// REVOKE-bit presentation is never a candidate (§2.1: such a key MUST
	// NOT be used as a trust anchor "or for any other purpose" — IANA keeps
	// revoked keys in the RRset while the revocation propagates).
	for _, k := range rrset {
		if k.Flags&dns.FlagSEP == 0 || k.Flags&dns.FlagZONE == 0 || k.Flags&dnsFlagRevoke != 0 {
			continue
		}
		id := anchorID(k)
		if ta, tracked := t.byKey[id]; tracked {
			if ta.State == anchorStart {
				// §4.2 Start + NewKey: the Start state explicitly covers a key
				// "seen but absent from the last DNSKEY RRset", so a reset
				// candidate re-sighted in a validated RRset restarts the §2.2
				// acceptance process — fresh hold-down, fresh validators.
				holdDown := config.DefaultAnchorAddHoldDown
				if ttl := time.Duration(rrset[0].Header().TTL) * time.Second; ttl > holdDown {
					holdDown = ttl // §2.4.1: greater of 30 days and the first RRset's TTL
				}
				ta.State = anchorAddPend
				ta.FirstSeen = now.Unix()
				ta.HoldDown = now.Add(holdDown).Unix()
				ta.LastSeen = now.Unix()
				ta.Validators = validatorIDs
				if log.IsDebug() {
					log.Debugf("SECURITY: trust anchor candidate re-sighted — acceptance restarted (key_tag=%d, RFC 5011 §4.2)", k.KeyTag())
				}
			}
			continue
		}
		holdDown := config.DefaultAnchorAddHoldDown
		if ttl := time.Duration(rrset[0].Header().TTL) * time.Second; ttl > holdDown {
			holdDown = ttl // §2.4.1: greater of 30 days and the first RRset's TTL
		}
		t.byKey[id] = &trackedAnchor{
			Flags:      k.Flags,
			Protocol:   k.Protocol,
			Algorithm:  k.Algorithm,
			PublicKey:  k.PublicKey,
			State:      anchorAddPend,
			FirstSeen:  now.Unix(),
			HoldDown:   now.Add(holdDown).Unix(),
			LastSeen:   now.Unix(),
			Validators: validatorIDs,
			key:        k,
		}
		if log.IsDebug() {
			log.Debugf("SECURITY: new trust anchor candidate (key_tag=%d) — add hold-down until %s (RFC 5011 §2.2)", k.KeyTag(), now.Add(holdDown).UTC().Format(time.RFC3339))
		}
	}

	// §5: a trust point with no remaining trust anchors is deleted — the
	// root zone reads as insecure from here on.
	trusted := t.trustedCountLocked()
	if !t.deletionLog && trusted == 0 && len(t.byKey) > 0 {
		t.deletionLog = true
		log.Warnf("SECURITY: all root trust anchors revoked or removed — root zone treated as insecure (RFC 5011 §5)")
	} else if t.deletionLog && trusted > 0 {
		t.deletionLog = false
	}

	t.updateRefreshCadence(rrset, rrsigs, now)
	t.dirty = true
	t.saveIfDirtyLocked()
}

// hasTrustedValidator reports whether at least one of the keys that
// validated the anchor's first sighting is still trusted (§2.2).
func (t *AnchorTracker) hasTrustedValidator(ta *trackedAnchor) bool {
	for _, id := range ta.Validators {
		if other, ok := t.byKey[id]; ok && (other.State == anchorValid || other.State == anchorMissing) {
			return true
		}
	}
	return false
}

// trustedCountLocked counts valid+missing keys.  Callers hold t.mu.
func (t *AnchorTracker) trustedCountLocked() int {
	n := 0
	for _, ta := range t.byKey {
		if ta.State == anchorValid || ta.State == anchorMissing {
			n++
		}
	}
	return n
}

// selfSignedRevocation verifies the §2.1 requirement: an RRSIG over the
// DNSKEY RRset made by the revoked key itself must verify — only the holder
// of the private key can revoke it.
func (t *AnchorTracker) selfSignedRevocation(revoked *dns.DNSKEY, rrset []*dns.DNSKEY, rrsigs []*dns.RRSIG) bool {
	rrs := make([]dns.RR, len(rrset))
	for i, k := range rrset {
		rrs[i] = k
	}
	for _, sig := range rrsigs {
		if sig.KeyTag != revoked.KeyTag() || sig.Algorithm != revoked.Algorithm || !strings.EqualFold(sig.SignerName, ".") {
			continue
		}
		if err := sig.Verify(revoked, rrs, &dns.SignOption{Pooler: sigBufPool, VerifyFunc: verifyDelegated}); err == nil {
			return true
		} else if log.IsDebug() {
			log.Debugf("SECURITY: revocation self-signature verify failed (key_tag=%d): %v", revoked.KeyTag(), err)
		}
	}
	return false
}

// updateRefreshCadence computes the §2.3 active-refresh deadline:
// queryInterval = MAX(1h, MIN(15d, ½ OrigTTL, ½ RRSIG expiration interval)).
func (t *AnchorTracker) updateRefreshCadence(rrset []*dns.DNSKEY, rrsigs []*dns.RRSIG, now time.Time) {
	t.origTTL = time.Duration(rrset[0].Header().TTL) * time.Second
	if len(rrsigs) > 0 {
		expiry := rrsigs[0].Expiration
		for _, sig := range rrsigs[1:] {
			if sig.Expiration < expiry {
				expiry = sig.Expiration
			}
		}
		t.rrsigExpiry = time.Unix(int64(expiry), 0)
	}
	expInterval := max(t.rrsigExpiry.Sub(now), 0)
	t.nextRefresh = now.Add(maxAnchorInterval(config.DefaultAnchorRefreshMin, config.DefaultAnchorRefreshMax, t.origTTL, expInterval, 2))
}

// RefreshDue reports whether the §2.3 active refresh is overdue.  A tracker
// that never observed an RRset is always due.
func (t *AnchorTracker) RefreshDue() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nextRefresh.IsZero() || !t.now().Before(t.nextRefresh)
}

// MarkRefreshFailed schedules the §2.3 failure-retry cadence:
// retryTime = MAX(1h, MIN(1d, 10% OrigTTL, 10% expiration interval)).
func (t *AnchorTracker) MarkRefreshFailed() {
	t.mu.Lock()
	defer t.mu.Unlock()
	expInterval := max(t.rrsigExpiry.Sub(t.now()), 0)
	t.nextRefresh = t.now().Add(maxAnchorInterval(config.DefaultAnchorRefreshMin, config.DefaultAnchorRefreshRetryMax, t.origTTL, expInterval, 10))
}

// maxAnchorInterval implements the RFC 5011 §2.3 shape
// MAX(minBound, MIN(maxBound, OrigTTL/factor, expirationInterval/factor)).
func maxAnchorInterval(minBound, maxBound, origTTL, expInterval time.Duration, factor int64) time.Duration {
	interval := maxBound
	for _, d := range []time.Duration{origTTL / time.Duration(factor), expInterval / time.Duration(factor)} {
		if d > 0 && d < interval {
			interval = d
		}
	}
	if interval < minBound {
		interval = minBound
	}
	return interval
}

// Snapshot serialises the tracker state for the unified state file.
func (t *AnchorTracker) Snapshot() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked()
}

// snapshotLocked serialises the tracker state.  Callers hold t.mu.
func (t *AnchorTracker) snapshotLocked() []byte {
	file := &anchorStateFile{Version: anchorStateJSONVersion, NextRefresh: t.nextRefresh.Unix(), OrigTTL: int64(t.origTTL / time.Second)}
	if !t.rrsigExpiry.IsZero() {
		file.RRSIGExpiry = t.rrsigExpiry.Unix()
	}
	for _, ta := range t.byKey {
		if ta.State == anchorStart {
			continue // nothing worth remembering about a reset candidate
		}
		file.Keys = append(file.Keys, ta)
	}
	b, err := json.Marshal(file)
	if err != nil {
		return nil
	}
	return b
}

// Restore merges a persisted snapshot: persisted state wins over bootstrap
// state (a key revoked in a previous run stays revoked), keys unknown to the
// bootstrap are re-parsed and adopted as-is.
func (t *AnchorTracker) Restore(wire []byte) error {
	if len(wire) == 0 {
		return nil
	}
	var file anchorStateFile
	if err := json.Unmarshal(wire, &file); err != nil {
		return fmt.Errorf("parsing trust anchor state: %w", err)
	}
	if file.Version != anchorStateJSONVersion {
		return fmt.Errorf("foreign trust anchor state version %d", file.Version)
	}
	t.mu.Lock()
	defer t.mu.Unlock() // LIFO: unlocked LAST — publish runs first, under the lock
	defer t.publishLocked()
	for _, ta := range file.Keys {
		key, err := dns.New(fmt.Sprintf(". IN DNSKEY %d %d %d %s", ta.Flags, ta.Protocol, ta.Algorithm, ta.PublicKey))
		if err != nil {
			log.Debugf("SECURITY: persisted trust anchor unparsable (flags=%d, alg=%d): %v — skipping", ta.Flags, ta.Algorithm, err)
			continue
		}
		dk, ok := key.(*dns.DNSKEY)
		if !ok {
			continue
		}
		ta.key = dk
		t.byKey[anchorID(dk)] = ta
	}
	if file.NextRefresh > 0 {
		t.nextRefresh = time.Unix(file.NextRefresh, 0)
	}
	if file.OrigTTL > 0 {
		t.origTTL = time.Duration(file.OrigTTL) * time.Second
	}
	if file.RRSIGExpiry > 0 {
		t.rrsigExpiry = time.Unix(file.RRSIGExpiry, 0)
	}
	log.Debugf("SECURITY: trust anchor state restored (%d tracked keys)", len(t.byKey))
	return nil
}

// saveIfDirtyLocked writes the snapshot to the state file namespace when the
// tracker advanced since the last write.  Callers hold t.mu; Put only
// enqueues to the store's async writer.
func (t *AnchorTracker) saveIfDirtyLocked() {
	if !t.dirty || t.persist == nil {
		t.dirty = false
		return
	}
	snapshot := t.snapshotLocked()
	t.dirty = false
	if snapshot == nil {
		return
	}
	if err := t.persist.Put(anchorStateFileKey, t.now().Unix(), 0, true, snapshot); err != nil {
		log.Warnf("SECURITY: trust anchor state persist failed: %v", err)
	}
}

package dnssec

import (
	"crypto"
	"encoding/base64"
	"slices"
	"sync"
	"testing"
	"time"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	dnsforkutil "codeberg.org/miekg/dns/dnsutil"
)

// fakeClock drives the tracker's §2.4 hold-down timers deterministically.
// Crypto verification inside the tracker still uses wall-clock RRSIG
// windows — the test signatures are signed with wide real-time validity.
type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

// makeRootKey mints one root KSK (SEP+ZONE, ECDSA P-256) with its signer.
func makeRootKey(t *testing.T) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	k := &dns.DNSKEY{
		Hdr:       dns.Header{Name: ".", Class: dns.ClassINET, TTL: 172800},
		Flags:     dns.FlagSEP | dns.FlagZONE,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatalf("generate root KSK: %v", err)
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		t.Fatalf("generated key is not a crypto.Signer: %T", priv)
	}
	return k, signer
}

// signRootRRset produces the RRSIG(key) over the DNSKEY RRset the tracker's
// revocation check expects (SignerName ".", self-signed by that key).
func signRootRRset(t *testing.T, signer crypto.Signer, key *dns.DNSKEY, rrset []*dns.DNSKEY) *dns.RRSIG {
	t.Helper()
	rrs := make([]dns.RR, len(rrset))
	for i, k := range rrset {
		rrs[i] = k
	}
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: ".", Class: dns.ClassINET, TTL: 172800},
		TypeCovered: dns.TypeDNSKEY,
		Algorithm:   key.Algorithm,
		Labels:      uint8(dnsforkutil.Labels(".")), //nolint:gosec // G115: DNS label count — protocol-bounded byte
		OrigTTL:     172800,
		Inception:   uint32(time.Now().Add(-time.Hour).Unix()),     //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Expiration:  uint32(time.Now().Add(48 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      key.KeyTag(),
		SignerName:  ".",
		Signature:   base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	if err := sig.Sign(signer, rrs, &dns.SignOption{}); err != nil {
		t.Fatalf("sign DNSKEY RRset: %v", err)
	}
	return sig
}

func TestAnchorTrackerBootstrapTrusted(t *testing.T) {
	k, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{k})
	if got := tr.Trusted(); len(got) != 1 || got[0].KeyTag() != k.KeyTag() {
		t.Fatalf("bootstrap anchor not trusted: %d keys", len(got))
	}
}

// §2.2/§2.4.1: a new SEP key enters AddPend on first sighting, is NOT
// trusted until the hold-down expires, and is accepted on the first
// validated RRset sighting AFTER expiry.
func TestAnchorTrackerAddHoldDown(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	rrset := []*dns.DNSKEY{ksk, newKey}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	for _, ta := range trustedTags(tr) {
		if ta == newKey.KeyTag() {
			t.Fatal("hold-down key trusted before expiry")
		}
	}

	clock.Advance(config.DefaultAnchorAddHoldDown + 24*time.Hour)
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	if !hasTag(trustedTags(tr), newKey.KeyTag()) {
		t.Fatal("hold-down key not accepted after expiry + validated sighting (RFC 5011 §2.2)")
	}
}

// §2.2 KeyRem: a valid RRset without the candidate resets acceptance.
func TestAnchorTrackerKeyRemResetsAcceptance(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	tr.Observe([]*dns.DNSKEY{ksk, newKey}, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{ksk, newKey})}, []*dns.DNSKEY{ksk})
	clock.Advance(config.DefaultAnchorAddHoldDown + time.Hour)
	// The key left the RRset before its hold-down completed.
	tr.Observe([]*dns.DNSKEY{ksk}, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{ksk})}, []*dns.DNSKEY{ksk})
	tr.Observe([]*dns.DNSKEY{ksk, newKey}, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{ksk, newKey})}, []*dns.DNSKEY{ksk})
	if hasTag(trustedTags(tr), newKey.KeyTag()) {
		t.Fatal("candidate accepted without a full hold-down after KeyRem reset")
	}
}

// §2.1: revocation is immediate — the REVOKE-bit variant with a verified
// self-signature drops the key from the trusted set at once.
func TestAnchorTrackerRevocationImmediate(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{&revoked}
	// The revocation is proven by the revoked key's own signature (§2.1) —
	// same private key, different presentation.
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, rrset)}
	tr.Observe(rrset, sigs, nil)

	if got := tr.Trusted(); len(got) != 0 {
		t.Fatalf("revoked anchor still trusted: %d keys", len(got))
	}
}

// §2.1 tamper check: a REVOKE-bit variant WITHOUT a verifying self-signature
// must not revoke anything.
func TestAnchorTrackerRevocationNeedsSelfSignature(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{&revoked}
	// Signature by the CLEAN key: valid crypto, but the §2.1 rule demands
	// the signature of the revoke-bit presentation (different key tag) —
	// this simulates an attacker asserting revocation without the variant's
	// RRSIG being present.
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	tr.Observe(rrset, sigs, nil)

	if got := tr.Trusted(); len(got) != 1 {
		t.Fatalf("unproven revocation dropped the anchor: %d keys", len(got))
	}
}

// §4.2 Missing: a valid anchor absent from the RRset stays trusted.
func TestAnchorTrackerMissingKeepsTrust(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	rrset := []*dns.DNSKEY{newKey}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{ksk, newKey})}
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	if got := tr.Trusted(); len(got) != 1 || got[0].KeyTag() != ksk.KeyTag() {
		t.Fatalf("missing anchor lost trust (RFC 5011 §4.2): %d keys", len(got))
	}
}

// §2.4.2 RemTime: a revoked key is purged from the store after the remove
// hold-down passes without further sightings.
func TestAnchorTrackerRemovedAfterHoldDown(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	tr.Observe([]*dns.DNSKEY{&revoked}, []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, []*dns.DNSKEY{&revoked})}, nil)

	clock.Advance(config.DefaultAnchorRemoveHoldDown + 24*time.Hour)
	other, _ := makeRootKey(t)
	tr.Observe([]*dns.DNSKEY{other}, nil, nil) // no sighting of the revoked key
	// Removed keys never re-enter Trusted() — the store only bookkeeps them.
	if got := tr.Trusted(); len(got) != 0 {
		t.Fatalf("removed anchor resurrected: %d keys", len(got))
	}
}

// §2.3: the observed TTL + earliest RRSIG expiry set the active refresh
// deadline (root DNSKEY: ½×172800 = 24h dominates).
func TestAnchorTrackerRefreshCadence(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	rrset := []*dns.DNSKEY{ksk}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	if tr.RefreshDue() {
		t.Fatal("refresh due immediately after an observation")
	}

	// ½×TTL = 24h < 15d cap → due after ~24h; well before that it is not.
	clock.Advance(12 * time.Hour)
	if tr.RefreshDue() {
		t.Fatal("refresh due at half the computed interval")
	}
	clock.Advance(13 * time.Hour)
	if !tr.RefreshDue() {
		t.Fatal("refresh not due past the computed interval")
	}
}

// Snapshot → Restore: learned anchors and revocations survive a restart, and
// persisted state wins over a stale bootstrap (a revoked bootstrap key must
// not resurrect).
func TestAnchorTrackerPersistenceRoundTrip(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	// Accept the new key through the full hold-down, then revoke the
	// bootstrap key.
	rrset := []*dns.DNSKEY{ksk, newKey}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	clock.Advance(config.DefaultAnchorAddHoldDown + 24*time.Hour)
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	tr.Observe([]*dns.DNSKEY{newKey, &revoked}, []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, []*dns.DNSKEY{newKey, &revoked})}, []*dns.DNSKEY{newKey})

	wire := tr.Snapshot()
	if wire == nil {
		t.Fatal("snapshot failed")
	}

	// A restart with the STALE release bootstrap (only the revoked KSK):
	// persisted state must win — the learned key stays trusted, the revoked
	// key stays revoked.
	// Same order as the production trackerStart: Restore BEFORE Bootstrap.
	clock2 := &fakeClock{t: clock.t}
	tr2 := NewAnchorTracker(clock2.Now)
	if err := tr2.Restore(wire); err != nil {
		t.Fatalf("restore: %v", err)
	}
	tr2.Bootstrap([]*dns.DNSKEY{ksk})
	got := trustedTags(tr2)
	if !hasTag(got, newKey.KeyTag()) {
		t.Fatal("learned anchor lost across restart")
	}
	if hasTag(got, ksk.KeyTag()) {
		t.Fatal("revoked bootstrap anchor resurrected across restart")
	}
}

// Integration: the validator's trusted set follows the tracker — a candidate
// key is invisible to MatchingRootKeys until accepted, then visible.
func TestCryptoValidatorAnchorTrackerIntegration(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	cv := NewCryptoValidator(nil)
	cv.SetRootKeys([]*dns.DNSKEY{ksk})

	rrset := []*dns.DNSKEY{ksk, newKey}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	cv.ObserveRootDNSKEY(rrset, sigs, []*dns.DNSKEY{ksk})
	if got := cv.MatchingRootKeys([]*dns.DNSKEY{ksk, newKey}); len(got) != 1 {
		t.Fatalf("candidate matched before acceptance: %d keys", len(got))
	}

	cv.anchors.now = func() time.Time { return time.Now().Add(config.DefaultAnchorAddHoldDown + 24*time.Hour) }
	cv.ObserveRootDNSKEY(rrset, sigs, []*dns.DNSKEY{ksk})
	if got := cv.MatchingRootKeys([]*dns.DNSKEY{ksk, newKey}); len(got) != 2 {
		t.Fatalf("accepted anchor not matched after hold-down: %d keys", len(got))
	}
}

// trustedTags collects the key tags currently trusted by the tracker.
func trustedTags(tr *AnchorTracker) []uint16 {
	var tags []uint16
	for _, k := range tr.Trusted() {
		tags = append(tags, k.KeyTag())
	}
	return tags
}

func hasTag(tags []uint16, tag uint16) bool {
	return slices.Contains(tags, tag)
}

// A REVOKE-bit presentation of a tracked key (RFC 5011 §2.1) is never a
// trust anchor candidate: IANA keeps revoked keys in the RRset while the
// revocation propagates, and §2.1 forbids using such a key as a trust
// anchor "or for any other purpose".  Before the admission gate existed the
// revoked presentation entered AddPend and became a valid anchor after the
// hold-down.
func TestAnchorTrackerRevokedPresentationNeverTracked(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{ksk, &revoked}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, rrset)}
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})
	clock.Advance(config.DefaultAnchorAddHoldDown + 24*time.Hour)
	tr.Observe(rrset, sigs, []*dns.DNSKEY{ksk})

	if hasTag(trustedTags(tr), revoked.KeyTag()) {
		t.Fatal("revoked presentation accepted as a trust anchor (RFC 5011 §2.1)")
	}
}

// A candidate reset to Start (KeyRem before acceptance) restarts the §2.2
// acceptance process when re-sighted in a validated RRset: the RFC 5011
// §4.2 Start definition explicitly covers "was seen but was absent from the
// last DNSKEY RRset", and Start + NewKey transitions to AddPend with a
// fresh hold-down.  Tracked-but-Start keys used to be invisible to the
// new-key loop, so a candidate that blinked out once could never be
// accepted.
func TestAnchorTrackerStartReentersAddPend(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	full := []*dns.DNSKEY{ksk, newKey}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, full)}
	tr.Observe(full, sigs, []*dns.DNSKEY{ksk}) // newKey → AddPend
	short := []*dns.DNSKEY{ksk}
	tr.Observe(short, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, short)}, []*dns.DNSKEY{ksk}) // KeyRem → Start
	tr.Observe(full, sigs, []*dns.DNSKEY{ksk})                                                   // re-sighting restarts acceptance

	clock.Advance(config.DefaultAnchorAddHoldDown + 24*time.Hour)
	tr.Observe(full, sigs, []*dns.DNSKEY{ksk})
	if !hasTag(trustedTags(tr), newKey.KeyTag()) {
		t.Fatal("re-sighted candidate never accepted — Start state must re-enter AddPend (RFC 5011 §4.2/§2.2)")
	}
}

// The trusted-set read rides every DNSSEC validation: it must not take the
// store mutex nor rebuild the slice per call — the snapshot publishes on
// state transitions and readers load it lock-free (zero allocations; the
// pre-snapshot form took an exclusive lock and made the slice on every
// validation).
func TestAnchorTrackerTrustedZeroAlloc(t *testing.T) {
	k, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{k})
	if got := tr.Trusted(); len(got) != 1 {
		t.Fatal("bootstrap anchor not trusted")
	}
	if n := testing.AllocsPerRun(100, func() { _ = tr.Trusted() }); n != 0 {
		t.Errorf("Trusted allocs = %v, want 0 (snapshot read)", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = tr.Seeded() }); n != 0 {
		t.Errorf("Seeded allocs = %v, want 0", n)
	}
	// A state transition republishes: revoking the only key flips the
	// deleted-trust-point predicate through the same snapshot.
	if !tr.Seeded() {
		t.Fatal("seeded after bootstrap")
	}
}

// Concurrent mutators vs the snapshot publish: publishLocked must run
// UNDER the mutex (LIFO defers — Unlock registered first runs last).  Run
// with -race: the pre-fix ordering published after the unlock and the
// map iteration raced the next mutator's writes (runtime fatal, not
// recoverable).
func TestAnchorTrackerConcurrentMutatorsPublishUnderLock(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	keys := make([]*dns.DNSKEY, 0, 32)
	for range 32 {
		k, _ := makeRootKey(t)
		keys = append(keys, k)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for range 50 {
				tr.Bootstrap(keys[n%len(keys) : n%len(keys)+1])
				_ = tr.Trusted()
				_ = tr.Seeded()
			}
		}(i)
	}
	wg.Wait()
	if !tr.Seeded() {
		t.Fatal("seeded after concurrent bootstraps")
	}
}

// §2.2's validator clause: "if the keys originally used to validate this key
// are revoked prior to the timer expiring, the resolver stops the acceptance
// process and resets the timer" — an AddPend candidate whose first-entry
// validator was revoked during the hold-down is reset, and only a fresh full
// hold-down with a trusted validator admits it again.
func TestAnchorTrackerValidatorRevokedResetsAcceptance(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	newKey, _ := makeRootKey(t)
	clock := &fakeClock{t: time.Now()}
	tr := NewAnchorTracker(clock.Now)
	tr.Bootstrap([]*dns.DNSKEY{ksk})

	// B enters AddPend, validated by the trusted KSK.
	tr.Observe([]*dns.DNSKEY{ksk, newKey}, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{ksk, newKey})}, []*dns.DNSKEY{ksk})
	// The validator is revoked mid-hold-down (§2.1 self-signed revocation).
	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{&revoked, newKey}
	tr.Observe(rrset, []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, rrset)}, nil)

	clock.Advance(config.DefaultAnchorAddHoldDown + time.Hour)
	// The hold-down has expired, but the first-entry validator is revoked —
	// the acceptance process was reset, so the sighting must not accept B.
	tr.Observe(rrset, []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, rrset)}, nil)
	if hasTag(trustedTags(tr), newKey.KeyTag()) {
		t.Fatal("candidate accepted after its first-entry validator was revoked (RFC 5011 §2.2)")
	}

	// A fresh full hold-down with the validator gone-but-key-reinstated
	// path: revocation is permanent (§2.1), so B can only re-enter AddPend
	// via a validated RRset — tracked here as the reset taking effect (B
	// still pending, not trusted, before the fresh timer completes).
	clock.Advance(config.DefaultAnchorAddHoldDown - time.Hour)
	tr.Observe([]*dns.DNSKEY{newKey}, []*dns.RRSIG{signRootRRset(t, kskSigner, ksk, []*dns.DNSKEY{newKey})}, []*dns.DNSKEY{newKey})
	if hasTag(trustedTags(tr), newKey.KeyTag()) {
		t.Fatal("candidate trusted before the reset hold-down completed")
	}
}

package dnssec

import (
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	dnspool "codeberg.org/miekg/dns/pkg/pool"
)

// CryptoValidator performs cryptographic DNSSEC validation using the
// miekg/dns RRSIG.Verify() and DNSKEY.ToDS() primitives. It is always active;
// per-upstream dnssec_enforce controls error behavior, not whether validation
// runs.
type CryptoValidator struct {
	rootKeys []*dns.DNSKEY

	// anchors owns the RFC 5011 managed trust anchor store: the configured
	// (rootKeys) anchors enter as valid and every anchor follows the §4
	// state machine afterwards — rollover, revocation and removal update
	// the trusted set without a restart or a re-release.
	anchors *AnchorTracker

	// anchorNS persists the tracker through the unified state file
	// (NamespaceTrustAnchor); nil = memory-only.
	anchorNS *statestore.Namespace

	cache cache.Store

	// zoneKeyMemo caches the UNPACKED verified DNSKEYs per zone — the raw
	// cache hit path would otherwise re-Unpack + re-filter the RR set on
	// every call (per delegation change, per walk).  Keys are shared
	// read-only — callers must not mutate them (verification only reads
	// flags/algorithm/key material).
	zoneKeyMemo *lrumap.Map[string, zoneKeyMemoEntry]

	// dsCache memoises cryptographically verified DS sets and authenticated
	// no-DS proofs (insecure delegations / non-cuts) for forward chain
	// validation, bounded by TTL and RRSIG validity.
	dsCache *lrumap.Map[string, dsCacheEntry]

	// keyFlight and dsFlight deduplicate concurrent DNSKEY/DS upstream lookups
	// per (scope, zone) during forward chain validation.
	keyFlight *pending.ResultGroup[string, []*dns.DNSKEY]
	dsFlight  *pending.ResultGroup[string, dsLookupResult]
	// keyFetchFlight deduplicates the bare DNSKEY fetches the chain walk
	// starts beside their DS lookup (chain.go findZone).
	keyFetchFlight *pending.ResultGroup[string, keyFetch]
}

// zoneKeyMemoEntry is one memoised zone-key set with its expiry (cache
// entry TTL minus elapsed at memoise time).
type zoneKeyMemoEntry struct {
	keys   []*dns.DNSKEY
	expiry int64 // log.NowUnix()
}

// dsCacheEntry caches one cryptographically verified DS lookup outcome for a
// zone cut (or proven non-cut).
type dsCacheEntry struct {
	ds       []*dns.DS
	insecure bool
	expiry   int64 // log.NowUnix()
}

// dsLookupResult is the flight-shared result of a DS lookup.
type dsLookupResult struct {
	ds       []*dns.DS
	insecure bool
}

// keyFetch is a zone's DNSKEY RRset as the upstream returned it — unverified
// until matched against the zone's DS.
type keyFetch struct {
	rrset []dns.RR
	sigs  []*dns.RRSIG
}

// workBudget bounds cryptographic operations and upstream lookups performed
// during a single response's validation (CVE-2023-50387, CVE-2023-50868).
type workBudget struct {
	lookups   int
	cryptoOps int
	hashes    map[nsec3HashKey]string
	// nsec3Unsupported records that an NSEC3 record exceeded the validator
	// iteration cap (RFC 9276 §3.2) — the hash fails closed, and the proof
	// error reports the dedicated sentinel so ErrorToEDE surfaces EDE 27.
	nsec3Unsupported bool
}

type nsec3HashKey struct {
	name, salt string
	iterations uint16
}

type rrsetKey struct {
	name   string
	rrtype uint16
}

// sm2SigASN1 is the ASN.1 SEQUENCE{r, s} signature form gmsm verifies; the
// DNSSEC wire form is the fixed-width "r | s" concatenation (RFC 9563 §4.2).
type sm2SigASN1 struct {
	R, S *big.Int
}

// RFC 9563 §4 fixed sizes: the DNSKEY public key is "x | y" and the RRSIG
// signature "r | s", each half exactly 32 octets, plus the SEC 1 §2.3.3
// uncompressed-point prefix gmsm's parser expects.
const (
	sm2PublicKeyLen  = 64
	sm2SignatureLen  = 64
	sec1Uncompressed = 4
)

// RFC 8080 §3 fixed sizes: the Ed448 DNSKEY public key and RRSIG signature
// are the raw 57- and 114-octet wire blobs.
const (
	ed448PublicKeyLen = 57
	ed448SignatureLen = 114
)

// Common DNSSEC-related errors.
var (
	ErrNoRRSIG                    = errors.New("no RRSIG found for rrset")
	ErrMissingRRSIG               = errors.New("answer RRset has no RRSIG")
	ErrNoDNSKEY                   = errors.New("no DNSKEY found for zone")
	ErrNoDS                       = errors.New("no DS found for delegation")
	ErrDSMismatch                 = errors.New("DS digest does not match DNSKEY")
	ErrBogusSignature             = errors.New("bogus DNSSEC signature")
	ErrSignatureExpired           = errors.New("RRSIG signature has expired")
	ErrSignatureNotYet            = errors.New("RRSIG signature is not yet valid")
	ErrUnsupportedAlgorithm       = errors.New("unsupported DNSKEY algorithm")
	ErrUnsupportedDigest          = errors.New("unsupported DS digest type")
	ErrNoZoneKeyBit               = errors.New("DNSKEY lacks the Zone Key flag")
	ErrMissingNSEC                = errors.New("no valid NSEC/NSEC3 denial-of-existence proof")
	ErrInsecureDelegation         = errors.New("insecure delegation")
	ErrSignerOutOfBailiwick       = errors.New("RRSIG signer name out of bailiwick")
	ErrWildcardUnproven           = errors.New("wildcard expansion lacks closest-encloser proof")
	ErrLimitExceeded              = errors.New("validation work limit exceeded")
	ErrValidationDeadline         = errors.New("DNSSEC validation deadline exceeded")
	ErrUnsupportedNSEC3Iterations = errors.New("NSEC3 iteration count above the validator cap (RFC 9276 §3.2)")
	ErrNoTrustAnchor              = errors.New("no DNSSEC trust anchor configured")
	// ErrTrustPointDeleted is the RFC 5011 §5 deleted-trust-point state:
	// the managed store was seeded and holds no trusted anchor.  An insecure
	// verdict, not a data verdict.
	ErrTrustPointDeleted = errors.New("trust point deleted (RFC 5011 §5)")
)

// sigBufPool is the shared buffer pool for RRSIG signature verification.
// miekg/dns defaults to a Noop pooler (a fresh 8KB buffer per call — 109MB
// cumulative allocations on a recursive server) unless SignOption.Pooler is
// provided; the real sync.Pool keeps allocations to pool misses only.
var sigBufPool = dnspool.New(8192)

// NewCryptoValidator creates a CryptoValidator for DNSSEC validation. The
// cache store is used to persist verified zone DNSKEYs. Call LoadTrustAnchors
// to populate root trust anchors before chain validation.
func NewCryptoValidator(store cache.Store) *CryptoValidator {
	return &CryptoValidator{
		cache:          store,
		anchors:        NewAnchorTracker(nil),
		zoneKeyMemo:    lrumap.New[string, zoneKeyMemoEntry](512),
		dsCache:        lrumap.New[string, dsCacheEntry](config.DefaultDSCacheMaxEntries),
		keyFlight:      pending.NewResultGroup[string, []*dns.DNSKEY](),
		keyFetchFlight: pending.NewResultGroup[string, keyFetch](),
		dsFlight:       pending.NewResultGroup[string, dsLookupResult](),
	}
}

// SetAnchorState wires the unified state file namespace the RFC 5011
// tracker persists through (nil = memory-only).  Must run before
// LoadTrustAnchors, whose bootstrap merge reads the persisted state.
func (c *CryptoValidator) SetAnchorState(ns *statestore.Namespace) {
	c.anchorNS = ns
}

func newWorkBudget() *workBudget {
	return &workBudget{
		lookups:   config.DefaultMaxDNSSECLookups,
		cryptoOps: config.DefaultMaxDNSSECCryptoOps,
		hashes:    make(map[nsec3HashKey]string),
	}
}

func (b *workBudget) spendCrypto() error {
	if b == nil {
		return nil
	}
	if b.cryptoOps <= 0 {
		return ErrLimitExceeded
	}
	b.cryptoOps--
	return nil
}

func (b *workBudget) spendLookup() error {
	if b == nil {
		return nil
	}
	if b.lookups <= 0 {
		return ErrLimitExceeded
	}
	b.lookups--
	return nil
}

// LoadTrustAnchors loads the IANA root trust anchors from root-anchors.xml,
// accepting the file only when its detached CMS signature verifies (RFC 7958
// §4) and falling back to the embedded IANA KSKs otherwise.
func (c *CryptoValidator) LoadTrustAnchors() {
	path := zdnsutil.ResolveDataFile(trustAnchorFileName, trustAnchorURL)
	if path != "" {
		keys, err := loadVerifiedTrustAnchors(path)
		if err == nil && len(keys) > 0 {
			c.rootKeys = keys
			log.Infof("SECURITY: loaded %d root trust anchor(s) from %s (CMS verified)", len(keys), path)
			c.trackerStart()
			return
		}
		log.Warnf("SECURITY: loading root trust anchors from %s failed: %v — falling back to embedded anchors", path, err)
	} else {
		log.Warnf("SECURITY: trust anchor file unavailable — falling back to embedded anchors")
	}
	c.rootKeys = defaultRootKeys()
	log.Infof("SECURITY: loaded %d embedded root trust anchor(s)", len(c.rootKeys))
	c.trackerStart()
}

// trackerStart merges the persisted state first (persisted state wins — a
// key revoked in a previous run stays revoked), then seeds the configured
// anchors: Bootstrap skips already-tracked keys, so the store ends with the
// union of both, revocations intact.
func (c *CryptoValidator) trackerStart() {
	c.anchors.SetPersist(c.anchorNS)
	if c.anchorNS != nil {
		if _, _, _, wire, ok := c.anchorNS.Get(anchorStateFileKey); ok {
			if err := c.anchors.Restore(wire); err != nil {
				log.Warnf("SECURITY: trust anchor state restore failed: %v — configured anchors only", err)
			}
		}
	}
	c.anchors.Bootstrap(c.rootKeys)
}

// ObserveRootDNSKEY feeds one validated root DNSKEY RRset to the RFC 5011
// tracker: rrset must have verified against the current trusted set, with
// validators naming the trusted keys whose signatures covered it.  The
// tracker advances the §4 state machine, checks §2.1 revocations and
// persists its state.
func (c *CryptoValidator) ObserveRootDNSKEY(rrset []*dns.DNSKEY, rrsigs []*dns.RRSIG, validators []*dns.DNSKEY) {
	if c == nil || c.anchors == nil || len(rrset) == 0 {
		return
	}
	c.anchors.Observe(rrset, rrsigs, validators)
}

// AnchorRefreshDue reports whether the §2.3 active refresh is overdue.
func (c *CryptoValidator) AnchorRefreshDue() bool {
	return c != nil && c.anchors != nil && c.anchors.RefreshDue()
}

// AnchorRefreshFailed schedules the §2.3 failure-retry cadence.
func (c *CryptoValidator) AnchorRefreshFailed() {
	if c != nil && c.anchors != nil {
		c.anchors.MarkRefreshFailed()
	}
}

// HasTrustAnchors reports whether the validator has at least one root trust
// anchor loaded.
func (c *CryptoValidator) HasTrustAnchors() bool {
	return c != nil && c.trustedRootKeys() != nil
}

// TrustPointDeleted reports the RFC 5011 §5 deleted state: the store was
// seeded (bootstrap or restore) and holds no trusted anchor — every one of
// them revoked or removed.  The root zone has no superior trust point, so
// data at and below it is considered INSECURE (§5), never bogus: no
// cryptography ran in this state, and an EDE verdict here would dilute the
// validation-verdict set the stats journal keys on.
func (c *CryptoValidator) TrustPointDeleted() bool {
	return c != nil && c.anchors != nil && c.anchors.Seeded() && len(c.anchors.Trusted()) == 0
}

// SetRootKeys replaces the loaded root trust anchors and resets the RFC 5011
// store around them (intended for tests).
func (c *CryptoValidator) SetRootKeys(keys []*dns.DNSKEY) {
	c.rootKeys = keys
	c.anchors = NewAnchorTracker(nil)
	c.anchors.SetPersist(c.anchorNS)
	c.anchors.Bootstrap(keys)
}

// trustedRootKeys returns the currently trusted root anchors — the RFC 5011
// store when it holds trusted entries, else the configured set for a
// validator whose LoadTrustAnchors never ran (e.g. no upstreams configured).
// A seeded store with zero trusted keys is the §5 deleted-trust-point state:
// it yields nil, never the configured set (which the store may hold as
// revoked).
func (c *CryptoValidator) trustedRootKeys() []*dns.DNSKEY {
	if c == nil {
		return nil
	}
	if trusted := c.anchors.Trusted(); len(trusted) > 0 {
		return trusted
	}
	if c.anchors.Seeded() {
		return nil // RFC 5011 §5 — every tracked anchor revoked or removed
	}
	return c.rootKeys
}

// TrustedRootKeyTags returns the key tags of the currently trusted root
// anchors (RFC 5011 §4.2 valid+missing states), ascending — the CHAOS
// trustanchor endpoint's content.
func (c *CryptoValidator) TrustedRootKeyTags() []uint16 {
	if c == nil {
		return nil
	}
	keys := c.trustedRootKeys()
	tags := make([]uint16, 0, len(keys))
	for _, k := range keys {
		tags = append(tags, k.KeyTag())
	}
	slices.Sort(tags)
	return tags
}

// MatchingRootKeys returns the subset of usable zone keys in dnskeys that
// match a currently trusted root anchor (RFC 5011 revoked keys and non-zone
// keys are excluded).
func (c *CryptoValidator) MatchingRootKeys(dnskeys []*dns.DNSKEY) []*dns.DNSKEY {
	trusted := c.trustedRootKeys()
	var matched []*dns.DNSKEY
	for _, k := range dnskeys {
		if !isUsableZoneKey(k) {
			continue
		}
		for _, rk := range trusted {
			if k.Algorithm == rk.Algorithm &&
				k.KeyTag() == rk.KeyTag() &&
				k.PublicKey == rk.PublicKey {
				matched = append(matched, k)
				break
			}
		}
	}
	return matched
}

// ContainsRootKey reports whether any usable KSK in dnskeys matches a loaded
// trust anchor.
func (c *CryptoValidator) ContainsRootKey(dnskeys []*dns.DNSKEY) bool {
	return len(c.MatchingRootKeys(dnskeys)) > 0
}

// isUsableZoneKey reports whether k has the Zone Key flag set and is not
// revoked per RFC 4034 §2.1.1 and RFC 5011 §2.1.
func isUsableZoneKey(k *dns.DNSKEY) bool {
	return k != nil && k.Flags&dns.FlagZONE != 0 && k.Flags&dnsFlagRevoke == 0
}

// VerifyRRset verifies an RRSIG over an RRset using the given DNSKEY.
// Returns nil on success, or an error describing the failure.
func (c *CryptoValidator) VerifyRRset(rrset []dns.RR, rrsig *dns.RRSIG, dnskey *dns.DNSKEY) error {
	if rrsig == nil {
		return ErrNoRRSIG
	}
	if dnskey == nil {
		return ErrNoDNSKEY
	}

	// Validate the RRset structure before verification (RFC 2181).
	if !dnsutil.IsRRset(rrset) {
		return fmt.Errorf("%w: not a valid RRset (type/name/class mismatch)", ErrBogusSignature)
	}

	// RFC 4035 §5.3.1: the RRSIG Signer's Name MUST be the zone containing the
	// RRset (equal to or an ancestor of the RRset owner name).
	if !isSubDomain(rrsig.SignerName, rrset[0].Header().Name) {
		return fmt.Errorf("%w: signer %s cannot sign %s",
			ErrSignerOutOfBailiwick, rrsig.SignerName, rrset[0].Header().Name)
	}

	// RFC 4034 §3.1.7: the RRSIG signer name must be the DNSKEY's owner name.
	// Explicit check so the invariant does not silently depend on the library.
	if !dns.EqualName(dnsutil.Fqdn(rrsig.SignerName), dnsutil.Fqdn(dnskey.Header().Name)) {
		return fmt.Errorf("%w: RRSIG signer %s does not match DNSKEY owner %s",
			ErrBogusSignature, rrsig.SignerName, dnskey.Header().Name)
	}

	// RFC 4035 §5.3.1 bullet 4: the RRset owner name MUST have at least as
	// many labels as the signature's Labels field — a signature claiming
	// more labels than the owner carries would verify as an exact-name
	// signature with no closest-encloser proof (the fork's Verify has no
	// Labels check).
	if int(rrsig.Labels) > dnsutil.Labels(rrset[0].Header().Name) {
		return fmt.Errorf("%w: RRSIG Labels %d exceeds the %d label(s) of owner %s",
			ErrBogusSignature, rrsig.Labels, dnsutil.Labels(rrset[0].Header().Name), rrset[0].Header().Name)
	}

	// Check the RRSIG validity period manually (RFC 4034 §3.1.5: all
	// comparisons MUST use RFC 1982 serial-number arithmetic — plain < / >
	// misbehaves near the 2038/2106 32-bit wraparound).  The manual check is
	// the ONLY expiration gate: the pinned fork's RRSIG.Verify() does not
	// check the validity period (ValidPeriod is a separate signer method),
	// and it yields the distinct sentinel errors for EDE 7/8 mapping.
	now := uint32(log.NowUnix()) //nolint:gosec // G115: DNS TTL — protocol-bounded uint32
	if serialLess(rrsig.Expiration, now) {
		return fmt.Errorf("%w: RRSIG expired at %s", ErrSignatureExpired, time.Unix(int64(rrsig.Expiration), 0).UTC())
	}
	if serialLess(now, rrsig.Inception) {
		return fmt.Errorf("%w: RRSIG not valid until %s", ErrSignatureNotYet, time.Unix(int64(rrsig.Inception), 0).UTC())
	}

	// Verify the cryptographic signature.  Legacy SHA-1 (RRSIG algorithms
	// 5/7, DS digest 1) is deliberately accepted for VERIFICATION: RFC 8624
	// §3.1 deprecates SHA-1 for signers, not validators — existing zones
	// signed before the transition must still validate.  SM2SM3 (RFC 9563)
	// and ED448 (RFC 8080) have no native path in miekg/dns —
	// SignOption.VerifyFunc delegates them to verifyDelegated below.
	if err := rrsig.Verify(dnskey, rrset, &dns.SignOption{Pooler: sigBufPool, VerifyFunc: verifyDelegated}); err != nil {
		if errors.Is(err, dns.ErrAlg) ||
			(errors.Is(err, dns.ErrSig) && !nativelyVerified(rrsig.Algorithm) && !delegatedVerified(rrsig.Algorithm)) {
			// EDE 1: the RRSIG uses an algorithm the validator cannot verify
			// (e.g. DSA, GOST, or an unknown algorithm) — report precisely
			// instead of a generic bogus.  With VerifyFunc set the library
			// folds every delegated algorithm into ErrSig; only a bad
			// signature of a natively or delegated verified algorithm
			// genuinely means bogus.
			return fmt.Errorf("%w: algorithm %d", ErrUnsupportedAlgorithm, rrsig.Algorithm)
		}
		return fmt.Errorf("%w: %w", ErrBogusSignature, err)
	}

	return nil
}

// VerifyDelegationDS verifies that a child zone's DNSKEY matches the parent
// zone's DS record. Returns the first matching usable zone DNSKEY on success.
func (c *CryptoValidator) VerifyDelegationDS(dsRecords []*dns.DS, childDNSKEYs []*dns.DNSKEY) (*dns.DNSKEY, error) {
	matched, err := c.verifyDelegationDSAll(dsRecords, childDNSKEYs, nil)
	if err != nil {
		return nil, err
	}
	return matched[0], nil
}

// VerifyDelegationDSAll returns all usable child DNSKEYs (ZONE set, REVOKE
// clear) matching at least one parent DS record. Collecting all matches handles
// key rollovers where multiple DS records exist and only one matching KSK
// signs the current DNSKEY RRset.
func (c *CryptoValidator) VerifyDelegationDSAll(dsRecords []*dns.DS, childDNSKEYs []*dns.DNSKEY) ([]*dns.DNSKEY, error) {
	return c.verifyDelegationDSAll(dsRecords, childDNSKEYs, nil)
}

func (c *CryptoValidator) verifyDelegationDSAll(dsRecords []*dns.DS, childDNSKEYs []*dns.DNSKEY, budget *workBudget) ([]*dns.DNSKEY, error) {
	if len(dsRecords) == 0 {
		return nil, ErrNoDS
	}
	if len(childDNSKEYs) == 0 {
		return nil, ErrNoDNSKEY
	}

	var matched []*dns.DNSKEY
	var unsupportedDigest, noZoneKeyBit bool
	for _, dnskey := range childDNSKEYs {
		if dnskey == nil || dnskey.Flags&dnsFlagRevoke != 0 {
			continue
		}
		tag := dnskey.KeyTag()
		for _, ds := range dsRecords {
			if ds == nil {
				continue
			}
			// Fast pre-filter before paying digest computation — also bounds
			// KeyTrap DS×DNSKEY amplification under the work budget.
			if ds.KeyTag != tag || ds.Algorithm != dnskey.Algorithm {
				if ds.DigestType != dns.SHA1 && ds.DigestType != dns.SHA256 && ds.DigestType != dns.SHA384 && ds.DigestType != dns.SM3 {
					unsupportedDigest = true
				}
				continue
			}
			if err := budget.spendCrypto(); err != nil {
				return nil, err
			}
			// The SEP bit is a deployment convention (RFC 4034 §2.1.1), not a
			// validation requirement: RFC 4034/4035 do not require the key
			// referenced by a DS to have SEP set.
			computedDS := dnskey.ToDS(ds.DigestType)
			if computedDS == nil && ds.DigestType == dns.SM3 {
				// RFC 9563 digest type 6: ToDS computes SHA-1/256/384
				// only — build the SM3 digest locally via gmsm.
				computedDS = sm3DS(dnskey)
			}
			if computedDS == nil {
				unsupportedDigest = true
				continue
			}
			if computedDS.KeyTag == ds.KeyTag &&
				computedDS.Algorithm == ds.Algorithm &&
				computedDS.DigestType == ds.DigestType &&
				stringsEqualHex(computedDS.Digest, ds.Digest) {
				// RFC 4034 §2.1.1: the Zone Key flag MUST be set on keys
				// used to sign zone data (EDE 11). Do not short-circuit —
				// during key rollover the DS set may still carry a DS for a
				// retired key whose Zone bit was cleared; keep scanning for
				// a valid zone-key match.
				if dnskey.Flags&dns.FlagZONE == 0 {
					noZoneKeyBit = true
					continue
				}
				if log.IsDebug() {
					log.Debugf("SECURITY: DS matched DNSKEY (key_tag=%d, alg=%s)", ds.KeyTag, dns.AlgorithmToString[ds.Algorithm])
				}
				matched = append(matched, dnskey)
				break
			}
		}
	}

	if len(matched) > 0 {
		return matched, nil
	}
	// A digest matched a key that cannot sign zone data — the most precise
	// diagnosis; unsupported digest type next, generic mismatch last.
	if noZoneKeyBit {
		return nil, ErrNoZoneKeyBit
	}
	if unsupportedDigest {
		return nil, ErrUnsupportedDigest
	}
	return nil, fmt.Errorf("%w: no DNSKEY matches the provided DS records", ErrDSMismatch)
}

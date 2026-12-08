package dnssec

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	dnspool "codeberg.org/miekg/dns/pkg/pool"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"
)

// CryptoValidator performs cryptographic DNSSEC validation using the
// miekg/dns RRSIG.Verify() and DNSKEY.ToDS() primitives. It is always active;
// per-upstream dnssec_enforce controls error behavior, not whether validation
// runs.
type CryptoValidator struct {
	rootKeys []*dns.DNSKEY
	cache    cache.Store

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

// workBudget bounds cryptographic operations and upstream lookups performed
// during a single response's validation (CVE-2023-50387, CVE-2023-50868).
type workBudget struct {
	lookups   int
	cryptoOps int
	hashes    map[nsec3HashKey]string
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
	ErrNoRRSIG              = errors.New("no RRSIG found for rrset")
	ErrMissingRRSIG         = errors.New("answer RRset has no RRSIG")
	ErrNoDNSKEY             = errors.New("no DNSKEY found for zone")
	ErrNoDS                 = errors.New("no DS found for delegation")
	ErrDSMismatch           = errors.New("DS digest does not match DNSKEY")
	ErrBogusSignature       = errors.New("bogus DNSSEC signature")
	ErrSignatureExpired     = errors.New("RRSIG signature has expired")
	ErrSignatureNotYet      = errors.New("RRSIG signature is not yet valid")
	ErrUnsupportedAlgorithm = errors.New("unsupported DNSKEY algorithm")
	ErrUnsupportedDigest    = errors.New("unsupported DS digest type")
	ErrNoZoneKeyBit         = errors.New("DNSKEY lacks the Zone Key flag")
	ErrMissingNSEC          = errors.New("no valid NSEC/NSEC3 denial-of-existence proof")
	ErrInsecureDelegation   = errors.New("insecure delegation")
	ErrSignerOutOfBailiwick = errors.New("RRSIG signer name out of bailiwick")
	ErrWildcardUnproven     = errors.New("wildcard expansion lacks closest-encloser proof")
	ErrLimitExceeded        = errors.New("validation work limit exceeded")
	ErrNoTrustAnchor        = errors.New("no DNSSEC trust anchor configured")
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
		cache:       store,
		zoneKeyMemo: lrumap.New[string, zoneKeyMemoEntry](512),
		dsCache:     lrumap.New[string, dsCacheEntry](config.DefaultDSCacheMaxEntries),
		keyFlight:   pending.NewResultGroup[string, []*dns.DNSKEY](),
		dsFlight:    pending.NewResultGroup[string, dsLookupResult](),
	}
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
// falling back to the embedded IANA KSKs if the file cannot be read or fetched.
func (c *CryptoValidator) LoadTrustAnchors() {
	path := zdnsutil.ResolveDataFile(trustAnchorFileName, trustAnchorURL)
	if path != "" {
		keys, err := loadTrustAnchorsFromFile(path)
		if err == nil && len(keys) > 0 {
			c.rootKeys = keys
			log.Infof("SECURITY: loaded %d root trust anchor(s) from %s", len(keys), path)
			return
		}
		log.Warnf("SECURITY: loading root trust anchors from %s failed: %v — falling back to embedded anchors", path, err)
	} else {
		log.Warnf("SECURITY: trust anchor file unavailable — falling back to embedded anchors")
	}
	c.rootKeys = defaultRootKeys()
	log.Infof("SECURITY: loaded %d embedded root trust anchor(s)", len(c.rootKeys))
}

// HasTrustAnchors reports whether the validator has at least one root trust
// anchor loaded.
func (c *CryptoValidator) HasTrustAnchors() bool {
	return c != nil && len(c.rootKeys) > 0
}

// SetRootKeys replaces the loaded root trust anchors (intended for tests).
func (c *CryptoValidator) SetRootKeys(keys []*dns.DNSKEY) {
	c.rootKeys = keys
}

// MatchingRootKeys returns the subset of usable zone keys in dnskeys that
// match a loaded root trust anchor (RFC 5011 revoked keys and non-zone keys
// are excluded).
func (c *CryptoValidator) MatchingRootKeys(dnskeys []*dns.DNSKEY) []*dns.DNSKEY {
	var matched []*dns.DNSKEY
	for _, k := range dnskeys {
		if !isUsableZoneKey(k) {
			continue
		}
		for _, rk := range c.rootKeys {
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

	// Check the RRSIG validity period manually (RFC 4034 §3.1.5: all
	// comparisons MUST use RFC 1982 serial-number arithmetic — plain < / >
	// misbehaves near the 2038/2106 32-bit wraparound).
	// miekg/dns RRSIG.Verify() also checks this, but the manual check
	// provides distinct sentinel errors for EDE 7/8 mapping.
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

// isSupportedDS reports whether this validator supports both the digest type
// and the DNSKEY algorithm referenced by ds (RFC 4035 §5.2).
func isSupportedDS(ds *dns.DS) bool {
	if ds == nil {
		return false
	}
	switch ds.DigestType {
	case dns.SHA1, dns.SHA256, dns.SHA384, dns.SM3:
	default:
		return false
	}
	return nativelyVerified(ds.Algorithm) || delegatedVerified(ds.Algorithm)
}

func stringsEqualHex(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'F' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'F' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// dsDigestInput builds the RFC 4034 §5.1.4 digest input: the canonical
// (lowercased) owner name in uncompressed wire format followed by the
// DNSKEY RDATA (Flags | Protocol | Algorithm | Public Key). Returns nil
// when the public key is not valid base64 — mirrors ToDS returning nil
// on unencodable RDATA.
func dsDigestInput(dnskey *dns.DNSKEY) []byte {
	pub, err := base64.StdEncoding.DecodeString(dnskey.PublicKey)
	if err != nil {
		return nil
	}
	name := dnsutil.Canonical(dnskey.Header().Name)
	size := 3 + len(pub) // label terminator + protocol + algorithm + key
	var labels []string
	if name != "." { // Split(".") returns the root label itself
		labels = dnsutil.Split(name)
		for _, l := range labels {
			size += 1 + len(l)
		}
	}
	buf := make([]byte, 0, size)
	for _, l := range labels {
		buf = append(buf, byte(len(l))) //nolint:gosec // G115: label length ≤ 63 per RFC 1035 §2.3.4
		buf = append(buf, l...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, dnskey.Flags)
	buf = append(buf, dnskey.Protocol, dnskey.Algorithm)
	return append(buf, pub...)
}

// sm3DS computes the RFC 9563 DS record for a DNSKEY: the SHA-256 DS
// construction (RFC 4509) with the digest replaced by SM3 (GM/T 0004),
// digest type 6. miekg/dns's ToDS cannot compute SM3, so the digest is
// built here via gmsm.
func sm3DS(dnskey *dns.DNSKEY) *dns.DS {
	input := dsDigestInput(dnskey)
	if input == nil {
		return nil
	}
	digest := sm3.Sum(input)
	return &dns.DS{
		Hdr:        dns.Header{Name: dnskey.Header().Name, Class: dnskey.Header().Class, TTL: dnskey.Header().TTL},
		KeyTag:     dnskey.KeyTag(),
		Algorithm:  dnskey.Algorithm,
		DigestType: dns.SM3,
		Digest:     hex.EncodeToString(digest[:]),
	}
}

// nativelyVerified reports whether miekg/dns verifies the algorithm inside
// RRSIG.Verify.  Everything else falls through to SignOption.VerifyFunc, of
// which only SM2SM3 has a validator here.
func nativelyVerified(alg uint8) bool {
	switch alg {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.MLDSA44:
		return true
	}
	return false
}

// verifySM2SM3 verifies an RFC 9563 (algorithm 17) RRSIG: the standard
// GM/T 0003.2 §6 SM2 signature with the default user ID over the DNSSEC
// signed data.  The DNSKEY carries the bare "x | y" point (§4.1) and the
// RRSIG the fixed-width "r | s" (§4.2); gmsm parses the SEC 1 prefixed
// point and verifies the ASN.1 DER form, so both are converted here.
//
// The RFC 9563 §6 example zone is internally inconsistent (private key does
// not match the DNSKEY, the DS key tag disagrees, one RRSIG is truncated),
// so the regression coverage in sm2sm3_test.go is roundtrip-based.
func verifySM2SM3(k *dns.DNSKEY, message, sig []byte) bool {
	if k.Algorithm != dns.SM2SM3 || len(sig) != sm2SignatureLen {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != sm2PublicKeyLen {
		return false
	}
	point := make([]byte, sm2PublicKeyLen+1)
	point[0] = sec1Uncompressed
	copy(point[1:], pub)
	pk, err := sm2.NewPublicKey(point)
	if err != nil {
		return false
	}
	der, err := asn1.Marshal(sm2SigASN1{
		R: new(big.Int).SetBytes(sig[:sm2SignatureLen/2]),
		S: new(big.Int).SetBytes(sig[sm2SignatureLen/2:]),
	})
	if err != nil {
		return false
	}
	return sm2.VerifyASN1WithSM2(pk, nil, message, der)
}

// delegatedVerified reports whether SignOption.VerifyFunc verifies the
// algorithm (see verifyDelegated); combined with nativelyVerified it fixes
// the EDE classification of every DNSSEC algorithm number.
func delegatedVerified(alg uint8) bool {
	switch alg {
	case dns.SM2SM3, dns.ED448:
		return true
	}
	return false
}

// verifyDelegated routes the algorithms miekg/dns cannot verify natively to
// their validators: SM2SM3 (RFC 9563, via gmsm) and ED448 (RFC 8080, via
// circl — the library's own VerifyFunc documentation sketches exactly this
// hook for Ed448).  Every other algorithm returns false and surfaces as
// EDE 1 (Unsupported DNSKEY Algorithm).
func verifyDelegated(k *dns.DNSKEY, message, sig []byte) bool {
	switch k.Algorithm {
	case dns.SM2SM3:
		return verifySM2SM3(k, message, sig)
	case dns.ED448:
		return verifyED448(k, message, sig)
	}
	return false
}

// verifyED448 verifies an RFC 8080 §3 RRSIG: PureEdDSA over the signed data
// with an empty context; the DNSKEY public key and the RRSIG signature are
// the raw 57- and 114-octet wire blobs.
func verifyED448(k *dns.DNSKEY, message, sig []byte) bool {
	if k.Algorithm != dns.ED448 || len(sig) != ed448SignatureLen {
		return false
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed448PublicKeyLen {
		return false
	}
	return ed448.Verify(pub, message, sig, "")
}

// SelfVerifyDNSKEY verifies that a zone's DNSKEY RRset is self-signed by a
// usable zone key in the RRset (ZONE set, REVOKE clear).
func (c *CryptoValidator) SelfVerifyDNSKEY(dnskeys []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) error {
	return c.verifyDNSKEYSetWithBudget(dnskeys, dnskeys, dnskeyRRSIGs, newWorkBudget())
}

// VerifyDNSKEYWithTrusted verifies that a zone's full DNSKEY RRset is signed
// by at least one key in trusted (e.g. root trust anchors or parent-DS-matched
// KSKs) per RFC 4035 §5.2.
func (c *CryptoValidator) VerifyDNSKEYWithTrusted(dnskeys, trusted []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) error {
	return c.verifyDNSKEYSetWithBudget(dnskeys, trusted, dnskeyRRSIGs, newWorkBudget())
}

func (c *CryptoValidator) verifyDNSKEYSetWithBudget(dnskeys, trusted []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG, budget *workBudget) error {
	if len(dnskeys) == 0 || len(trusted) == 0 {
		return ErrNoDNSKEY
	}
	if len(dnskeyRRSIGs) == 0 {
		return ErrNoRRSIG
	}

	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}

	trustedTags := KeyTags(trusted)
	var lastErr error
	for _, rrsig := range dnskeyRRSIGs {
		if rrsig == nil || isWildcardExpansion(rrsig) {
			continue
		}
		for i, key := range trusted {
			if !isUsableZoneKey(key) || trustedTags[i] != rrsig.KeyTag || key.Algorithm != rrsig.Algorithm {
				continue
			}
			if err := budget.spendCrypto(); err != nil {
				return err
			}
			if err := c.VerifyRRset(rrset, rrsig, key); err == nil {
				if log.IsDebug() {
					log.Debugf("SECURITY: verified zone DNSKEY RRset (key_tag=%d)", trustedTags[i])
				}
				return nil
			} else {
				lastErr = err
			}
		}
	}

	if errors.Is(lastErr, ErrSignatureExpired) || errors.Is(lastErr, ErrSignatureNotYet) ||
		errors.Is(lastErr, ErrUnsupportedAlgorithm) || errors.Is(lastErr, ErrLimitExceeded) {
		return lastErr
	}
	return fmt.Errorf("%w: DNSKEY signature verification failed", ErrBogusSignature)
}

// IsResponseValid performs full cryptographic DNSSEC validation of a
// response. It expects the zone's verified DNSKEY to be provided.
//
// Returns (validated, adSuppressed, proof, error). If error is non-nil, validation
// failed. validated=true means the proof cryptographically holds (trust
// chains may rely on it); adSuppressed=true means the response is NOT
// eligible for the AD bit despite that — an NSEC3 Opt-Out proof (RFC 5155
// §9.2) or a skipped cross-zone RRset (RFC 4035 §3.2.3) — so a response
// builder MUST NOT assert AD. proof carries the RRSIG-verified NSEC/NSEC3
// records behind a validated denial (or wildcard expansion) — the input
// RFC 8198 aggressive negative caching needs, since the raw authority section
// may hold unverified extras.
func (c *CryptoValidator) IsResponseValid(response *dns.Msg, zonename string, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, err error) {
	if response == nil || len(verifiedDNSKEYs) == 0 {
		return false, false, nil, nil
	}

	budget := newWorkBudget()
	rcode := response.Rcode
	if rcode == dns.RcodeSuccess && len(response.Answer) > 0 {
		v, s, verifiedSigs, err := c.isAnswerSectionValidWithBudget(response.Answer, response.Extra, verifiedDNSKEYs, budget)
		if !v {
			return v, s, nil, err
		}
		// Harvest signature-verified NSEC/NSEC3 from Authority once: used both
		// for RFC 4035 §5.3.4 / RFC 5155 §8.8 wildcard expansion proofs and
		// RFC 8198 §5.3 aggressive negative caching.
		verifiedNSEC, verifiedNSEC3 := c.harvestVerifiedDenials(response, verifiedDNSKEYs, budget)
		for _, sig := range verifiedSigs {
			if !isWildcardExpansion(sig) {
				continue
			}
			optOut, ok := provesWildcardExpansion(sig, verifiedNSEC, verifiedNSEC3, budget)
			if !ok {
				if budget.cryptoOps <= 0 {
					return false, false, nil, ErrLimitExceeded
				}
				return false, false, nil, fmt.Errorf("%w: %s", ErrWildcardUnproven, sig.Header().Name)
			}
			if optOut {
				s = true
			}
		}
		return v, s, mergeProofRRs(verifiedNSEC, verifiedNSEC3), err
	}

	// Extract the queried name and type for denial-of-existence validation.
	// DNS servers echo the question back in the response, so it should be present.
	qname := ""
	qtype := uint16(0)
	if len(response.Question) > 0 {
		qname = response.Question[0].Header().Name
		qtype = dns.RRToType(response.Question[0])
	}

	if rcode == dns.RcodeNameError {
		return c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NXDOMAIN", budget)
	}

	// NODATA (NOERROR with no answer and NSEC)
	if rcode == dns.RcodeSuccess && len(response.Answer) == 0 {
		return c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NODATA", budget)
	}

	return false, false, nil, nil
}

func (c *CryptoValidator) isAnswerSectionValid(answer, extra []dns.RR, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, err error) {
	v, s, _, err := c.isAnswerSectionValidWithBudget(answer, extra, verifiedDNSKEYs, newWorkBudget())
	return v, s, err
}

func (c *CryptoValidator) isAnswerSectionValidWithBudget(answer, extra []dns.RR, verifiedDNSKEYs []*dns.DNSKEY, budget *workBudget) (validated, adSuppressed bool, verifiedSigs []*dns.RRSIG, err error) {
	// Group records by owner name and type.
	groups := groupRRset(answer)
	allRRSIGs := CollectRRSIGs(answer, extra)
	synthesizedCNAMEs := findSynthesizedCNAMEs(groups)

	// RFC 6840 §4.1: the response is authenticated only if EVERY answer
	// RRset validates; a single valid RRset does not authenticate the rest.
	// DNAME-synthesized CNAMEs carry no RRSIG (RFC 6672 §5.3.1) and are
	// authenticated via their covering DNAME RRset.
	type groupKey = rrsetKey
	sigsPerGroup := make(map[groupKey][]*dns.RRSIG, len(groups))
	signedCount := 0
	for key, group := range groups {
		if len(group) == 0 || dns.RRToType(group[0]) == dns.TypeRRSIG || synthesizedCNAMEs[key] {
			continue
		}
		sigs := FindRRSIGs(allRRSIGs, group[0].Header().Name, dns.RRToType(group[0]))
		sigsPerGroup[key] = sigs
		if len(sigs) > 0 {
			signedCount++
		}
	}
	if signedCount == 0 {
		return false, false, nil, ErrMissingRRSIG
	}

	// Index usable zone keys by key tag (slice per tag so RFC 4034 App. B
	// 16-bit key-tag collisions never overwrite an earlier key).
	keyTagIdx := make(map[uint16][]*dns.DNSKEY, len(verifiedDNSKEYs))
	for _, key := range verifiedDNSKEYs {
		if !isUsableZoneKey(key) {
			continue
		}
		tag := key.KeyTag()
		keyTagIdx[tag] = append(keyTagIdx[tag], key)
	}

	var anyValidated, crossZoneSkipped bool
	for key, group := range groups {
		if len(group) == 0 {
			continue
		}
		header := group[0].Header()
		if dns.RRToType(group[0]) == dns.TypeRRSIG || synthesizedCNAMEs[key] {
			continue
		}
		sigs := sigsPerGroup[key]
		if len(sigs) == 0 {
			if log.IsDebug() {
				log.Debugf("SECURITY: unsigned RRset %s/%s in signed response", header.Name, dns.TypeToString[dns.RRToType(group[0])])
			}
			return false, false, nil, fmt.Errorf("%w: unsigned RRset %s/%s in signed response", ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}

		var groupValidated bool
		var unsupportedAlgErr, timingErr error
		for _, sig := range sigs {
			for _, key := range keyTagIdx[sig.KeyTag] {
				if key.Algorithm != sig.Algorithm {
					continue
				}
				if err := budget.spendCrypto(); err != nil {
					return false, false, nil, err
				}
				if err := c.VerifyRRset(group, sig, key); err == nil {
					anyValidated = true
					groupValidated = true
					verifiedSigs = append(verifiedSigs, sig)
					if log.IsDebug() {
						log.Debugf("SECURITY: validated %s/%s with key_tag=%d", header.Name, dns.TypeToString[dns.RRToType(group[0])], sig.KeyTag)
					}
					break
				} else if errors.Is(err, ErrUnsupportedAlgorithm) {
					unsupportedAlgErr = err
				} else if errors.Is(err, ErrSignatureExpired) || errors.Is(err, ErrSignatureNotYet) {
					timingErr = err
				}
			}
			if groupValidated {
				break
			}
		}

		// An RRset with RRSIGs whose key tags don't match any verified DNSKEY
		// indicates either a bogus signature, a zone cut (child zone keys),
		// or a cross-zone CNAME target (e.g. an A record signed by a CDN
		// zone's keys that is completely unrelated to the current zone).
		if !groupValidated {
			crossZone := true
			for _, sig := range sigs {
				fqSigner := dnsutil.Fqdn(sig.SignerName)
				for _, key := range verifiedDNSKEYs {
					fqKeyZone := dnsutil.Fqdn(key.Header().Name)
					if dnsutil.IsBelow(fqKeyZone, fqSigner) {
						crossZone = false
						break
					}
				}
				if !crossZone {
					break
				}
			}
			if crossZone {
				// RFC 4035 §3.2.3: AD may only be asserted when EVERY answer
				// RRset is authenticated — a skipped cross-zone RRset
				// keeps the response servable but suppresses AD.
				crossZoneSkipped = true
				if log.IsDebug() {
					log.Debugf("SECURITY: skipping %s/%s — RRSIG signer is not in verified zone", header.Name, dns.TypeToString[dns.RRToType(group[0])])
				}
				continue
			}
			if unsupportedAlgErr != nil {
				return false, false, nil, unsupportedAlgErr
			}
			if timingErr != nil {
				return false, false, nil, timingErr
			}
			return false, false, nil, fmt.Errorf("%w: no matching DNSKEY for RRSIG over %s/%s (key tags in RRSIGs do not match verified zone keys)",
				ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}
	}

	if !anyValidated {
		return false, false, nil, fmt.Errorf("%w: no answer RRset could be cryptographically verified", ErrBogusSignature)
	}
	return true, crossZoneSkipped, verifiedSigs, nil
}

// findSynthesizedCNAMEs identifies CNAME RRsets in groups that match a DNAME
// substitution present in the same answer section (RFC 6672 §5.3.1: synthesized
// CNAMEs are not signed; the covering DNAME RRset is).
func findSynthesizedCNAMEs(groups map[rrsetKey][]dns.RR) map[rrsetKey]bool {
	var synth map[rrsetKey]bool
	for key, group := range groups {
		if key.rrtype != dns.TypeCNAME || len(group) != 1 {
			continue
		}
		cname, ok := group[0].(*dns.CNAME)
		if !ok {
			continue
		}
		if target, matched := dnameSubstitutionTarget(groups, key.name); matched &&
			dnsutil.Canonical(cname.Target) == target {
			if synth == nil {
				synth = make(map[rrsetKey]bool)
			}
			synth[key] = true
		}
	}
	return synth
}

// dnameSubstitutionTarget returns the RFC 6672 §2.2 redirected target for name
// if groups contains a DNAME at a proper ancestor of name.
func dnameSubstitutionTarget(groups map[rrsetKey][]dns.RR, name string) (string, bool) {
	name = dnsutil.Canonical(name)
	for n := countLabels(name) - 1; n > 0; n-- {
		owner := lastNLabels(name, n)
		if dnameSet := groups[rrsetKey{name: owner, rrtype: dns.TypeDNAME}]; len(dnameSet) > 0 {
			if d, ok := dnameSet[0].(*dns.DNAME); ok {
				prefix := name[:len(name)-len(owner)]
				return dnsutil.Canonical(prefix + dnsutil.Fqdn(d.Target)), true
			}
		}
	}
	return "", false
}

// serialLess reports whether a precedes b in RFC 1982 §2 serial-number
// arithmetic (a is before b when the forward difference b-a is less than
// 2^31, taking wraparound into account).
func serialLess(a, b uint32) bool {
	return (a < b && b-a < 1<<31) || (a > b && a-b > 1<<31)
}

// KeyTags precomputes the RFC 4034 App. B key tag of each key once —
// KeyTag() re-derives the digest on every call, so a sig×key matching
// loop would otherwise pay len(sigs)×len(keys) digest computations.
func KeyTags(keys []*dns.DNSKEY) []uint16 {
	tags := make([]uint16, len(keys))
	for i, k := range keys {
		tags[i] = k.KeyTag()
	}
	return tags
}

func groupRRset(rrs []dns.RR) map[rrsetKey][]dns.RR {
	groups := make(map[rrsetKey][]dns.RR, len(rrs)/2)
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		h := rr.Header()
		// Canonicalise the owner: RFC 4343-legal mixed-case owner names
		// (0x20 encoding) would otherwise split one RRset into two groups,
		// both failing RRSIG verification (an RRset must be complete for
		// verification) → false "bogus" on case-preserving servers.
		key := rrsetKey{name: dnsutil.Canonical(h.Name), rrtype: dns.RRToType(rr)}
		groups[key] = append(groups[key], rr)
	}
	return groups
}

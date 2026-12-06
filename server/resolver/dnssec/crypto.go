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
	"zjdns/internal/log"
	"zjdns/internal/lrumap"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	dnspool "codeberg.org/miekg/dns/pkg/pool"
	"github.com/cloudflare/circl/sign/ed448"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/sm3"

	zdnsutil "zjdns/internal/dnsutil"
)

// CryptoValidator performs cryptographic DNSSEC validation using the
// miekg/dns RRSIG.Verify() and DNSKEY.ToDS() primitives. It is always active;
// the dnssec_enforce config option controls error behavior, not whether
// validation runs.
type CryptoValidator struct {
	rootKeys []*dns.DNSKEY
	cache    cache.Store

	// zoneKeyMemo caches the UNPACKED verified DNSKEYs per zone — the raw
	// cache hit path would otherwise re-Unpack + re-filter the RR set on
	// every call (per delegation change, per walk).  Keys are shared
	// read-only — callers must not mutate them (verification only reads
	// flags/algorithm/key material).
	zoneKeyMemo *lrumap.Map[string, zoneKeyMemoEntry]
}

// zoneKeyMemoEntry is one memoised zone-key set with its expiry (cache
// entry TTL minus elapsed at memoise time).
type zoneKeyMemoEntry struct {
	keys   []*dns.DNSKEY
	expiry int64 // log.NowUnix()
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
)

// sigBufPool is the shared buffer pool for RRSIG signature verification.
// miekg/dns defaults to a Noop pooler (a fresh 8KB buffer per call — 109MB
// cumulative allocations on a recursive server) unless SignOption.Pooler is
// provided; the real sync.Pool keeps allocations to pool misses only.
var sigBufPool = dnspool.New(8192)

// NewCryptoValidator creates a CryptoValidator for DNSSEC validation. The
// cache store is used to persist verified zone DNSKEYs. Call LoadTrustAnchors
// to populate root trust anchors when recursive resolution is needed.
func NewCryptoValidator(store cache.Store) *CryptoValidator {
	return &CryptoValidator{cache: store, zoneKeyMemo: lrumap.New[string, zoneKeyMemoEntry](512)}
}

// LoadTrustAnchors loads the IANA root trust anchors from file. Only needed
// for recursive resolution; upstream-only deployments can skip this call.
func (c *CryptoValidator) LoadTrustAnchors() {
	path := zdnsutil.ResolveDataFile(trustAnchorFileName, trustAnchorURL)
	if path == "" {
		log.Errorf("SECURITY: trust anchor path determination failed — no root trust anchors loaded")
		return
	}
	keys, err := loadTrustAnchorsFromFile(path)
	if err != nil {
		log.Errorf("SECURITY: loading root trust anchors from %s failed: %v", path, err)
		return
	}
	c.rootKeys = keys
	log.Infof("SECURITY: loaded %d root trust anchor(s) from %s", len(keys), path)
}

// ContainsRootKey reports whether any KSK in dnskeys matches a loaded trust
// anchor. Required before trusting self-verified root DNSKEYs.
func (c *CryptoValidator) ContainsRootKey(dnskeys []*dns.DNSKEY) bool {
	for _, rk := range c.rootKeys {
		for _, k := range dnskeys {
			if k.Algorithm == rk.Algorithm &&
				k.KeyTag() == rk.KeyTag() &&
				k.PublicKey == rk.PublicKey {
				return true
			}
		}
	}
	return false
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
// zone's DS record. Returns the matching DNSKEY on success.
func (c *CryptoValidator) VerifyDelegationDS(dsRecords []*dns.DS, childDNSKEYs []*dns.DNSKEY) (*dns.DNSKEY, error) {
	if len(dsRecords) == 0 {
		return nil, ErrNoDS
	}
	if len(childDNSKEYs) == 0 {
		return nil, ErrNoDNSKEY
	}

	var unsupportedDigest, noZoneKeyBit bool
	for _, ds := range dsRecords {
		for _, dnskey := range childDNSKEYs {
			// The SEP bit is a deployment convention (RFC 4034 §2.1.1), not a
			// validation requirement: RFC 4034/4035 do not require the key
			// referenced by a DS to have SEP set. Try every key; a digest
			// match is exact regardless of flags.
			computedDS := dnskey.ToDS(ds.DigestType)
			if computedDS == nil && ds.DigestType == dns.SM3 {
				// RFC 9563 digest type 6: ToDS computes SHA-1/256/384
				// only — build the SM3 digest locally via gmsm.
				computedDS = sm3DS(dnskey)
			}
			if computedDS == nil {
				// ToDS returns nil for digest types it cannot compute
				// (e.g. GOST) — remember for EDE 2 (Unsupported DS Digest
				// Type) if no DS matches after the loop.
				unsupportedDigest = true
				continue
			}
			if computedDS.KeyTag == ds.KeyTag &&
				computedDS.Algorithm == ds.Algorithm &&
				computedDS.DigestType == ds.DigestType &&
				computedDS.Digest == ds.Digest {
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
				return dnskey, nil
			}
		}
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

// SelfVerifyDNSKEY verifies that a zone's DNSKEY RRset is self-signed by the
// zone's KSK. This confirms that the DNSKEY records are authentic.
func (c *CryptoValidator) SelfVerifyDNSKEY(dnskeys []*dns.DNSKEY, dnskeyRRSIGs []*dns.RRSIG) error {
	if len(dnskeys) == 0 {
		return ErrNoDNSKEY
	}

	// Convert []*dns.DNSKEY to []dns.RR for Verify
	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}

	// The zone key self-signs the DNSKEY RRset. Try verifying with each key;
	// SEP is a convention, not a requirement (RFC 4034 §2.1.1).
	var verified bool
	kskTags := KeyTags(dnskeys)
	for _, rrsig := range dnskeyRRSIGs {
		for i, ksk := range dnskeys {
			if kskTags[i] != rrsig.KeyTag {
				continue
			}
			if err := c.VerifyRRset(rrset, rrsig, ksk); err == nil {
				verified = true
				if log.IsDebug() {
					log.Debugf("SECURITY: self-verified zone DNSKEY (key_tag=%d)", kskTags[i])
				}
				break
			}
		}
		if verified {
			break
		}
	}

	if !verified {
		return fmt.Errorf("%w: DNSKEY self-signature verification failed", ErrBogusSignature)
	}
	return nil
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
// records behind a validated denial (nil for positive answers) — the input
// RFC 8198 aggressive negative caching needs, since the raw authority section
// may hold unverified extras.
func (c *CryptoValidator) IsResponseValid(response *dns.Msg, zonename string, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, err error) {
	if response == nil || len(verifiedDNSKEYs) == 0 {
		return false, false, nil, nil
	}

	// For NOERROR/NXDOMAIN responses, validate the RRSIGs on answer records
	rcode := response.Rcode
	if rcode == dns.RcodeSuccess && len(response.Answer) > 0 {
		v, s, err := c.isAnswerSectionValid(response.Answer, response.Extra, verifiedDNSKEYs)
		if !v {
			return v, s, nil, err
		}
		// RFC 8198 §5.3: a validated answer's authority may carry the signed
		// denial proofs a wildcard expansion ships with (RFC 4035 §3.1.3) —
		// harvest the signature-verified subset so the aggressive-negative
		// index learns the range for later syntheses (the covering rules are
		// re-applied against each future query name at synthesis time).
		return v, s, c.harvestDenialProof(response, verifiedDNSKEYs), err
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
		return c.isNXDOMAINValid(response, qname, qtype, verifiedDNSKEYs)
	}

	// NODATA (NOERROR with no answer and NSEC)
	if rcode == dns.RcodeSuccess && len(response.Answer) == 0 {
		return c.isNODATAValid(response, qname, qtype, verifiedDNSKEYs)
	}

	return false, false, nil, nil
}

func (c *CryptoValidator) isAnswerSectionValid(answer, extra []dns.RR, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, err error) {
	// Group records by owner name and type
	groups := groupRRset(answer)
	allRRSIGs := CollectRRSIGs(answer, extra)

	// RFC 6840 §4.1: the response is authenticated only if EVERY answer
	// RRset validates; a single valid RRset does not authenticate the rest.
	// First count signed RRsets: an unsigned RRset in an otherwise signed
	// response fails the whole response. RRSIG records are the signatures
	// themselves — they are never validated as an RRset.
	// One pass: count signed groups with the same FindRRSIGs results the
	// validation loop below reuses (a pre-count used to re-scan every group).
	type groupKey = rrsetKey
	sigsPerGroup := make(map[groupKey][]*dns.RRSIG, len(groups))
	signedCount := 0
	for key, group := range groups {
		if len(group) == 0 || dns.RRToType(group[0]) == dns.TypeRRSIG {
			continue
		}
		sigs := FindRRSIGs(allRRSIGs, group[0].Header().Name, dns.RRToType(group[0]))
		sigsPerGroup[key] = sigs
		if len(sigs) > 0 {
			signedCount++
		}
	}
	if signedCount == 0 {
		return false, false, ErrMissingRRSIG
	}

	// Key tags are memoised once per validation: miekg's KeyTag() computes
	// the RFC 4034 App. B digest on every call, and the sig×key loop below
	// re-derived it for every pair (s signatures × k keys per RRset group,
	// per level, per query — dominating the verify setup cost for
	// ECDSA/Ed25519 zones).
	keyTagIdx := make(map[uint16]int, len(verifiedDNSKEYs))
	for i, key := range verifiedDNSKEYs {
		keyTagIdx[key.KeyTag()] = i
	}

	var anyValidated, crossZoneSkipped bool
	for key, group := range groups {
		if len(group) == 0 {
			continue
		}
		header := group[0].Header()
		if dns.RRToType(group[0]) == dns.TypeRRSIG {
			continue // signature records are not validated as an RRset
		}
		sigs := sigsPerGroup[key]
		if len(sigs) == 0 {
			if log.IsDebug() {
				log.Debugf("SECURITY: unsigned RRset %s/%s in signed response", header.Name, dns.TypeToString[dns.RRToType(group[0])])
			}
			return false, false, fmt.Errorf("%w: unsigned RRset %s/%s in signed response", ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}

		var groupValidated bool
		var unsupportedAlgErr error
		for _, sig := range sigs {
			keyIdx, tagMatch := keyTagIdx[sig.KeyTag]
			if tagMatch {
				key := verifiedDNSKEYs[keyIdx]
				if err := c.VerifyRRset(group, sig, key); err == nil {
					anyValidated = true
					groupValidated = true
					if log.IsDebug() {
						log.Debugf("SECURITY: validated %s/%s with key_tag=%d", header.Name, dns.TypeToString[dns.RRToType(group[0])], sig.KeyTag)
					}
					break
				} else if errors.Is(err, ErrUnsupportedAlgorithm) {
					// Remember ANY unsupported-algorithm failure — the
					// classification must not depend on RRSIG iteration
					// order when an RRset carries multiple signatures.
					unsupportedAlgErr = err
				}
			}
		}

		// An RRset with RRSIGs whose key tags don't match any verified DNSKEY
		// indicates either a bogus signature, a zone cut (child zone keys),
		// or a cross-zone CNAME target (e.g. an A record signed by a CDN
		// zone's keys that is completely unrelated to the current zone).
		// For cross-zone records (signer not in any verified DNSKEY zone), skip
		// the RRset rather than rejecting it. The CNAME resolver will validate
		// them against their own zone's DNSKEYs.
		// SECURITY NOTE: in mixed RRsets (verified + cross-zone), cross-zone
		// records pass unverified when any other RRset validates successfully.
		// For cross-zone records, skip the RRset — the CNAME resolver will
		// validate them against their own zone's DNSKEYs.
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
			// EDE 1: every attempted verification failed on an unsupported
			// algorithm — report that rather than the generic bogus.
			if unsupportedAlgErr != nil {
				return false, false, unsupportedAlgErr
			}
			return false, false, fmt.Errorf("%w: no matching DNSKEY for RRSIG over %s/%s (key tags in RRSIGs do not match verified zone keys)",
				ErrBogusSignature, header.Name, dns.TypeToString[dns.RRToType(group[0])])
		}
	}

	if !anyValidated {
		return false, false, fmt.Errorf("%w: no answer RRset could be cryptographically verified", ErrBogusSignature)
	}
	return true, crossZoneSkipped, nil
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

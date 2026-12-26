package dnssec

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/statestore"

	"codeberg.org/miekg/dns"
)

// IANA root-anchors.xml types (https://data.iana.org/root-anchors/root-anchors.xml).

type ianaTrustAnchor struct {
	XMLName    xml.Name        `xml:"TrustAnchor"`
	KeyDigests []ianaKeyDigest `xml:"KeyDigest"`
}

type ianaKeyDigest struct {
	ValidFrom  string `xml:"validFrom,attr"`
	ValidUntil string `xml:"validUntil,attr"`
	KeyTag     uint32 `xml:"KeyTag"`
	Algorithm  uint8  `xml:"Algorithm"`
	DigestType uint8  `xml:"DigestType"`
	Digest     string `xml:"Digest"`
	PublicKey  string `xml:"PublicKey"`
	Flags      uint32 `xml:"Flags"`
}

const (
	trustAnchorFileName = "root-anchors.xml"
	trustAnchorURL      = "https://data.iana.org/root-anchors/root-anchors.xml"

	// trustAnchorP7sFileName/URL is the detached CMS signature IANA publishes
	// beside root-anchors.xml (RFC 7958 §4) — loadVerifiedTrustAnchors
	// requires it before the XML is trusted.
	trustAnchorP7sFileName = "root-anchors.p7s"
	trustAnchorP7sURL      = "https://data.iana.org/root-anchors/root-anchors.p7s"

	// dnsFlagRevoke is the DNSKEY REVOKE flag (RFC 5011 §2.1).
	dnsFlagRevoke = 0x0080
)

var (
	errNoValidAnchor = errors.New("no valid trust anchors found")

	// embeddedRootAnchorRRs holds the current IANA root KSKs (KSK-2017 tag
	// 20326 and KSK-2024 tag 38696) as an offline fallback when root-anchors.xml
	// cannot be read or fetched at startup.
	embeddedRootAnchorRRs = []string{
		". IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=",
		". IN DNSKEY 257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=",
	}
)

// defaultRootKeys parses the embedded IANA root KSK fallback records.
func defaultRootKeys() []*dns.DNSKEY {
	keys := make([]*dns.DNSKEY, 0, len(embeddedRootAnchorRRs))
	for _, rec := range embeddedRootAnchorRRs {
		rr, err := dns.New(rec)
		if err != nil {
			continue
		}
		if k, ok := rr.(*dns.DNSKEY); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

// loadTrustAnchorsFromFile parses an IANA root-anchors.xml file and returns the
// DNSKEY records for all valid KSK entries (those with PublicKey + Flags and
// not yet expired, and not revoked per RFC 5011 §2.1).
func loadTrustAnchorsFromFile(path string) ([]*dns.DNSKEY, error) {
	//nolint:gosec // path is derived from os.Executable(), not user input
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var ta ianaTrustAnchor
	if err := xml.Unmarshal(data, &ta); err != nil {
		return nil, fmt.Errorf("xml parse failed: %w", err)
	}

	now := time.Now().UTC()
	var keys []*dns.DNSKEY

	for i := range ta.KeyDigests {
		kd := &ta.KeyDigests[i]

		// Only use entries that contain a public key (KSK records).
		if kd.PublicKey == "" || kd.Flags == 0 {
			continue
		}

		// Skip keys that are not yet valid: RFC 7958 anchors may be published
		// ahead of their validFrom and must not be trusted early.
		if kd.ValidFrom != "" {
			validFrom, err := time.Parse(time.RFC3339, kd.ValidFrom)
			if err != nil {
				log.Debugf("SECURITY: unparseable validFrom for trust anchor key_tag=%d: %v — skipping", kd.KeyTag, err)
				continue
			}
			if now.Before(validFrom) {
				log.Debugf("SECURITY: skipping trust anchor that is not yet valid (key_tag=%d, valid_from=%s)", kd.KeyTag, kd.ValidFrom)
				continue
			}
		}

		// Skip expired keys. Fail closed on malformed timestamps: a
		// security-critical trust store must not accept unparseable data.
		if kd.ValidUntil != "" {
			validUntil, err := time.Parse(time.RFC3339, kd.ValidUntil)
			if err != nil {
				log.Debugf("SECURITY: unparseable validUntil for trust anchor key_tag=%d: %v — skipping", kd.KeyTag, err)
				continue
			}
			if now.After(validUntil) {
				log.Debugf("SECURITY: skipping expired trust anchor (key_tag=%d, valid_until=%s)", kd.KeyTag, kd.ValidUntil)
				continue
			}
		}

		// Construct a DNSKEY record string and parse it.
		rr, err := dns.New(fmt.Sprintf(". IN DNSKEY %d 3 %d %s", kd.Flags, kd.Algorithm, kd.PublicKey))
		if err != nil {
			log.Debugf("SECURITY: parsing trust anchor key_tag=%d from file failed: %v", kd.KeyTag, err)
			continue
		}
		dnskey, ok := rr.(*dns.DNSKEY)
		if !ok {
			log.Debugf("SECURITY: trust anchor key_tag=%d from file is not a DNSKEY record", kd.KeyTag)
			continue
		}
		if dnskey.Flags&dns.FlagSEP == 0 || dnskey.Flags&dns.FlagZONE == 0 {
			log.Debugf("SECURITY: trust anchor key_tag=%d from file missing required DNSKEY flags (SEP/ZONE)", kd.KeyTag)
			continue
		}
		if dnskey.Flags&dnsFlagRevoke != 0 {
			log.Debugf("SECURITY: skipping revoked trust anchor key_tag=%d (RFC 5011 §2.1)", kd.KeyTag)
			continue
		}
		// RFC 7958 §2.1: every anchor entry carries the KeyTag and the
		// Digest integrity checks — the IANA file always has both, so an
		// entry missing either is corrupt or tampered.  Fail closed on the
		// missing checks too: silently trusting an unchecked entry would let
		// a zeroed KeyTag+Digest pair substitute a trust anchor.
		if kd.KeyTag == 0 || kd.Digest == "" {
			log.Warnf("SECURITY: trust anchor entry missing KeyTag or Digest (key_tag=%d) — skipping (RFC 7958 §2.1)", kd.KeyTag)
			continue
		}
		// RFC 7958 §2.1: the XML KeyTag must match the reconstructed key, or
		// the file is corrupt or tampered — fail closed rather than trust it.
		if uint32(dnskey.KeyTag()) != kd.KeyTag {
			log.Debugf("SECURITY: trust anchor key tag mismatch (computed=%d, xml=%d) — skipping", dnskey.KeyTag(), kd.KeyTag)
			continue
		}
		// The XML digest must match the reconstructed key (RFC 7958 §2.1):
		// the digest is the integrity check the file format intends.
		want, err := hex.DecodeString(strings.NewReplacer(" ", "", "\n", "", "\t", "").Replace(kd.Digest))
		if err != nil {
			log.Debugf("SECURITY: unparseable digest for trust anchor key_tag=%d: %v — skipping", kd.KeyTag, err)
			continue
		}
		ds := ComputeDS(dnskey, kd.DigestType)
		if ds == nil {
			// ComputeDS returns nil for unsupported digest types (e.g. GOST94)
			// and un-packable keys — fail closed like every other malformed
			// anchor branch instead of dereferencing nil.
			log.Debugf("SECURITY: unsupported digest type %d for trust anchor key_tag=%d — skipping", kd.DigestType, kd.KeyTag)
			continue
		}
		got, err := hex.DecodeString(ds.Digest)
		if err != nil || !bytes.Equal(got, want) {
			log.Debugf("SECURITY: trust anchor digest mismatch (key_tag=%d) — skipping", kd.KeyTag)
			continue
		}
		keys = append(keys, dnskey)
		log.Debugf("SECURITY: loaded trust anchor from file (key_tag=%d, algorithm=%s)", dnskey.KeyTag(), dns.AlgorithmToString[dnskey.Algorithm])
	}

	if len(keys) == 0 {
		return nil, errNoValidAnchor
	}
	return keys, nil
}

// loadVerifiedTrustAnchors loads root-anchors.xml only after its detached
// CMS signature (root-anchors.p7s, RFC 7958 §4) verifies against the
// embedded ICANN Root CA.  Fail closed: an XML without a verifiable
// signature is rejected — the embedded anchors are the fallback, so the
// failure mode is known-good keys, never unverified ones.
func loadVerifiedTrustAnchors(xmlPath string) ([]*dns.DNSKEY, error) {
	p7sPath := zdnsutil.ResolveDataFile(trustAnchorP7sFileName, trustAnchorP7sURL)
	if p7sPath == "" {
		return nil, errors.New("root-anchors.p7s unavailable — trust anchor set unverifiable (RFC 7958 §4)")
	}
	xmlBytes, err := os.ReadFile(xmlPath) //nolint:gosec // paths come from ResolveDataFile — a fixed name beside the executable, not user input
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", xmlPath, err)
	}
	p7sBytes, err := os.ReadFile(p7sPath) //nolint:gosec // same provenance as xmlPath
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", p7sPath, err)
	}
	if err := verifyRootAnchorCMS(xmlBytes, p7sBytes); err != nil {
		return nil, err
	}
	return loadTrustAnchorsFromFile(xmlPath)
}

// SetAnchorState wires the unified state file namespace the RFC 5011
// tracker persists through (nil = memory-only).  Must run before
// LoadTrustAnchors, whose bootstrap merge reads the persisted state.
func (c *CryptoValidator) SetAnchorState(ns *statestore.Namespace) {
	c.anchorNS = ns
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

// IsTrustedRootKeyTag reports whether the key tag belongs to an active root
// KSK the validator currently trusts — the RFC 8509 §2.2 sentinel check.
// Only sentinel-labeled queries reach this (the label parser gates it), so
// the per-key KeyTag digest cost never lands on ordinary names.
func (c *CryptoValidator) IsTrustedRootKeyTag(tag uint16) bool {
	if c == nil {
		return false
	}
	for _, k := range c.trustedRootKeys() {
		if k.KeyTag() == tag {
			return true
		}
	}
	return false
}

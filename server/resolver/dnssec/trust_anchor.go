package dnssec

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"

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

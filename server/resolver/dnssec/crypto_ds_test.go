package dnssec

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestVerifyDelegationDS_Matching(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	ds := ksk.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}

	matched, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Errorf("matching DS should pass: %v", err)
	}
	if len(matched) != 1 || matched[0].KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %v != expected %d", matched, ksk.KeyTag())
	}
}

func TestVerifyDelegationDS_UnsupportedDigest(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	// Digest type 3 (GOST) is not computable by ToDS (SHA1/256/384 only).
	ds := &dns.DS{
		Hdr:    dns.Header{Name: dnsutil.Fqdn(childZone), Class: dns.ClassINET, TTL: 3600},
		KeyTag: ksk.KeyTag(), Algorithm: dns.ECDSAP256SHA256, DigestType: 3, Digest: "deadbeef",
	}

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if !errors.Is(err, ErrUnsupportedDigest) {
		t.Errorf("unsupported digest type should map to ErrUnsupportedDigest, got %v", err)
	}
}

func TestVerifyDelegationDS_NoZoneKeyBit(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	// Key without the Zone Key flag (RFC 4034 §2.1.1) — digest matches but
	// the key is not allowed to sign zone data.
	badKey, _ := genTestKey(childZone, dns.FlagSEP)
	ds := badKey.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{badKey})
	if !errors.Is(err, ErrNoZoneKeyBit) {
		t.Errorf("key without Zone Key flag should map to ErrNoZoneKeyBit, got %v", err)
	}
}

func TestVerifyDelegationDS_ZoneKeyRollover(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	// Retired key with the Zone bit cleared (key rollover) alongside the
	// current zone key — the scan must not short-circuit on the retired DS.
	retired, _ := genTestKey(childZone, dns.FlagSEP)
	current, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	dsRetired := retired.ToDS(dns.SHA256)
	dsCurrent := current.ToDS(dns.SHA256)
	if dsRetired == nil || dsCurrent == nil {
		t.Fatal("ToDS returned nil")
	}

	matched, err := cv.VerifyDelegationDSAll([]*dns.DS{dsRetired, dsCurrent}, []*dns.DNSKEY{retired, current})
	if err != nil {
		t.Errorf("rollover DS set with a valid zone key should pass: %v", err)
	}
	if len(matched) == 0 || matched[0].KeyTag() != current.KeyTag() {
		t.Errorf("matched key tag %v != current key tag %d", matched, current.KeyTag())
	}
}

func TestVerifyDelegationDS_SM3(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	ds := ComputeDS(ksk, dns.SM3)
	if ds == nil {
		t.Fatal("ComputeDS(SM3) returned nil")
	}

	matchedKey, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Errorf("matching SM3 DS (RFC 9563) should pass: %v", err)
	}
	if len(matchedKey) != 1 || matchedKey[0].KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %v != expected %d", matchedKey, ksk.KeyTag())
	}
}

func TestVerifyDelegationDS_SM3Mismatch(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	// Digest type 6 is computable via gmsm — a wrong digest must be a
	// mismatch, not the unsupported-digest skip.
	ds := ComputeDS(ksk, dns.SM3)
	ds.Digest = "deadbeef"

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if !errors.Is(err, ErrDSMismatch) {
		t.Errorf("tampered SM3 DS should map to ErrDSMismatch, got %v", err)
	}
}

// TestSM3DSDigestConstruction pins the RFC 4034 §5.1.4 digest-input
// construction. RFC 9563 §6 ships no closed example (the shown DNSKEY's
// key tag does not match the example DS), so the construction is
// cross-checked against the library's own ToDS(SHA-256) computation and
// the SM3 result is frozen as a regression vector.
func TestSM3DSDigestConstruction(t *testing.T) {
	// Fixed ECDSA P-256 DNSKEY (frozen from a one-off generation) so
	// digests are stable across runs.
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "Ia5n5UPIQNA/r39KBXpCk5drAn+XrLdGV7MHnoHhTtBiL1eovsQ6CPRuzwjMMw5qL/45KKA3l5hpU4zPqHOayQ==",
	}

	input := dsDigestInput(dnskey)
	if input == nil {
		t.Fatal("dsDigestInput returned nil")
	}

	// Same input, SHA-256: must reproduce the library's ToDS digest
	// byte-for-byte — proves owner canonicalisation and RDATA layout.
	sum := sha256.Sum256(input)
	if got, want := hex.EncodeToString(sum[:]), dnskey.ToDS(dns.SHA256).Digest; got != want {
		t.Errorf("manual digest input diverges from ToDS(SHA-256): got %s want %s", got, want)
	}

	ds := ComputeDS(dnskey, dns.SM3)
	if ds.DigestType != dns.SM3 {
		t.Errorf("ComputeDS(SM3) digest type = %d, want %d (SM3)", ds.DigestType, dns.SM3)
	}
	if ds.KeyTag != dnskey.KeyTag() {
		t.Errorf("ComputeDS(SM3) key tag = %d, want %d", ds.KeyTag, dnskey.KeyTag())
	}
	const wantSM3 = "bf2926ffa51421c1a6f5ac3022dc1d9ae93780842c914b7f18b6240556fcbc4d"
	if ds.Digest != wantSM3 {
		t.Errorf("SM3 digest regression vector changed: got %s want %s", ds.Digest, wantSM3)
	}
}

// TestComputeDS pins the one DS digest site every caller shares (delegation
// match and the RFC 7958 anchor load): the SHA digests are the library's own
// ToDS output, SM3 (RFC 9563 digest type 6, which ToDS cannot compute)
// carries the frozen TestSM3DSDigestConstruction vector, and computability
// never drifts from isSupportedDSDigest — the predicate the RFC 6975 DHU
// list is advertised from.
func TestComputeDS(t *testing.T) {
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "Ia5n5UPIQNA/r39KBXpCk5drAn+XrLdGV7MHnoHhTtBiL1eovsQ6CPRuzwjMMw5qL/45KKA3l5hpU4zPqHOayQ==",
	}

	for _, digestType := range []uint8{dns.SHA1, dns.SHA256, dns.SHA384} {
		got, want := ComputeDS(dnskey, digestType), dnskey.ToDS(digestType)
		if got == nil || want == nil || got.Digest != want.Digest {
			t.Errorf("ComputeDS(%d): got %v, want %v", digestType, got, want)
		}
	}
	if got := ComputeDS(dnskey, dns.SM3); got == nil || got.Digest != "bf2926ffa51421c1a6f5ac3022dc1d9ae93780842c914b7f18b6240556fcbc4d" {
		t.Errorf("ComputeDS(SM3) = %v, want the frozen SM3 vector", got)
	}
	for digestType := range 256 {
		if got, want := ComputeDS(dnskey, uint8(digestType)) != nil, isSupportedDSDigest(uint8(digestType)); got != want {
			t.Errorf("ComputeDS(%d) computable = %t, isSupportedDSDigest = %t", digestType, got, want)
		}
	}
}

func TestVerifyDelegationDS_NoZoneKeyOnly(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	badKey, _ := genTestKey(childZone, dns.FlagSEP)
	ds := badKey.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{badKey})
	if !errors.Is(err, ErrNoZoneKeyBit) {
		t.Errorf("only zone-flag-less keys should map to ErrNoZoneKeyBit, got %v", err)
	}
}

func TestVerifyDelegationDS_Mismatch(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	otherKey, _ := genTestKey("other.example.com", dns.FlagSEP|dns.FlagZONE)

	ds := ksk.ToDS(dns.SHA256)

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{otherKey})
	if err == nil {
		t.Error("mismatched DS should fail")
	}
}

func TestVerifyDelegationDS_SkipsNonSEP(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	zsk, _ := genTestKey(childZone, dns.FlagZONE)
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	ds := ksk.ToDS(dns.SHA256)

	matchedKey, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{zsk, ksk})
	if err != nil {
		t.Errorf("DS should match KSK even when ZSK present: %v", err)
	}
	if len(matchedKey) == 0 || matchedKey[0].Flags&dns.FlagSEP == 0 {
		t.Error("matched key should have SEP flag set")
	}
}

func TestSelfVerifyDNSKEY_Valid(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.net"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)

	dnskeys := []*dns.DNSKEY{ksk, zsk}
	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}
	rrsig := signRRset(rrset, zone, kskPriv, ksk.KeyTag(), dns.ECDSAP256SHA256)

	if err := cv.verifyDNSKEYSetWithBudget(dnskeys, dnskeys, []*dns.RRSIG{rrsig}, newWorkBudget()); err != nil {
		t.Errorf("self-verify should pass for valid self-signed DNSKEY: %v", err)
	}
}

func TestSelfVerifyDNSKEY_ForeignSignature(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.net"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)
	wrongKey, wrongPriv := genTestKey("attacker.com", dns.FlagSEP|dns.FlagZONE)

	dnskeys := []*dns.DNSKEY{ksk, zsk}
	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}
	rrsig := signRRset(rrset, zone, wrongPriv, wrongKey.KeyTag(), dns.ECDSAP256SHA256)

	if err := cv.verifyDNSKEYSetWithBudget(dnskeys, dnskeys, []*dns.RRSIG{rrsig}, newWorkBudget()); err == nil {
		t.Error("self-verify should fail when signed by foreign key")
	}
}

func TestSelfVerifyDNSKEY_NoSEPKey(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.net"
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	dnskeys := []*dns.DNSKEY{zsk}
	rrset := make([]dns.RR, len(dnskeys))
	for i, k := range dnskeys {
		rrset[i] = k
	}
	rrsig := signRRset(rrset, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	// RFC 4034 §2.1.2: SEP is a deployment convention, not a validation
	// requirement — a non-SEP key may sign the DNSKEY RRset (jellyfin.org).
	if err := cv.verifyDNSKEYSetWithBudget(dnskeys, dnskeys, []*dns.RRSIG{rrsig}, newWorkBudget()); err != nil {
		t.Errorf("self-verify should succeed for a non-SEP signer: %v", err)
	}
}

// TestVerifyDelegationDS_NonSEPKey reproduces the jellyfin.org scenario: a
// zone whose KSK lacks the SEP bit (flags 256) is still the key referenced by
// the parent DS. RFC 4034/4035 do not require SEP on the DS-referenced key.
func TestVerifyDelegationDS_NonSEPKey(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "jellyfin.org"
	ksk, _ := genTestKey(zone, dns.FlagZONE) // KSK without SEP (flags 256)
	ds := ksk.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}

	matched, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Fatalf("VerifyDelegationDS should accept a non-SEP DS-referenced key: %v", err)
	}
	if len(matched) == 0 || matched[0].KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %v, want %d", matched, ksk.KeyTag())
	}
}

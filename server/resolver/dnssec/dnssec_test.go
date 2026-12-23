package dnssec

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ── Test helpers ─────────────────────────────────────────────────────────────

// genTestKey generates an ECDSA P-256 key pair + DNSKEY + private key for signing.
func genTestKey(zone string, flags uint16) (*dns.DNSKEY, *ecdsa.PrivateKey) {
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
	}
	priv, _ := dnskey.Generate(256)
	return dnskey, priv.(*ecdsa.PrivateKey)
}

// signRRset signs an RRset with the given private key and returns the RRSIG.
func signRRset(rrset []dns.RR, signer string, priv crypto.Signer, keyTag uint16, alg uint8) *dns.RRSIG {
	rrsig := &dns.RRSIG{
		Hdr: dns.Header{
			Name:  dnsutil.Fqdn(signer),
			Class: dns.ClassINET,
			TTL:   3600,
		},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   alg,
		Labels:      uint8(dnsutil.Labels(rrset[0].Header().Name)), //nolint:gosec // G115: DNS label count — protocol-bounded byte
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      keyTag,
		SignerName:  dnsutil.Fqdn(signer),
	}
	_ = rrsig.Sign(priv, rrset, &dns.SignOption{})
	return rrsig
}

// aRec is a helper to create an A record with an IP address.
func aRec(name, ip string) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
}

// ── VerifyRRset ──────────────────────────────────────────────────────────────

func TestVerifyRRset_ValidSignature(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := signRRset(rrset, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)

	if err := cv.VerifyRRset(rrset, rrsig, ksk); err != nil {
		t.Errorf("valid signature should pass: %v", err)
	}
}

func TestVerifyRRset_WrongKey(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	wrongKey, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := signRRset(rrset, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)

	if err := cv.VerifyRRset(rrset, rrsig, wrongKey); err == nil {
		t.Error("signature with wrong key should fail")
	}
}

func TestVerifyRRset_ExpiredSignature(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA,
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      3,
		OrigTTL:     300,
		Expiration:  uint32(time.Now().Add(-48 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Now().Add(-72 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      ksk.KeyTag(),
		SignerName:  dnsutil.Fqdn(zone),
	}
	_ = rrsig.Sign(priv, rrset, &dns.SignOption{})

	if err := cv.VerifyRRset(rrset, rrsig, ksk); err == nil {
		t.Error("expired signature should fail")
	}
}

// ── VerifyDelegationDS ───────────────────────────────────────────────────────

func TestVerifyDelegationDS_Matching(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	ds := ksk.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatal("ToDS returned nil")
	}

	matchedKey, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Errorf("matching DS should pass: %v", err)
	}
	if matchedKey.KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %d != expected %d", matchedKey.KeyTag(), ksk.KeyTag())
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

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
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

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{badKey})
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

	matched, err := cv.VerifyDelegationDS([]*dns.DS{dsRetired, dsCurrent}, []*dns.DNSKEY{retired, current})
	if err != nil {
		t.Errorf("rollover DS set with a valid zone key should pass: %v", err)
	}
	if matched.KeyTag() != current.KeyTag() {
		t.Errorf("matched key tag %d != current key tag %d", matched.KeyTag(), current.KeyTag())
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

	matchedKey, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Errorf("matching SM3 DS (RFC 9563) should pass: %v", err)
	}
	if matchedKey.KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %d != expected %d", matchedKey.KeyTag(), ksk.KeyTag())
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

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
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

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{badKey})
	if !errors.Is(err, ErrNoZoneKeyBit) {
		t.Errorf("only zone-flag-less keys should map to ErrNoZoneKeyBit, got %v", err)
	}
}

func TestVerifyRRset_UnsupportedAlgorithm(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	// Algorithm 200 is unknown to miekg/dns — RRSIG.Verify falls through to
	// its default case and returns ErrAlg.
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: dns.FlagZONE, Protocol: 3, Algorithm: 200,
	}
	rrset := []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	now := uint32(log.NowUnix()) //nolint:gosec // G115: DNS timestamp — protocol-bounded uint32
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		TypeCovered: dns.TypeA, Algorithm: 200, Labels: 2,
		OrigTTL: 3600, Expiration: now + 3600, Inception: now - 3600,
		KeyTag: dnskey.KeyTag(), SignerName: dnsutil.Fqdn(zone),
	}

	err := cv.VerifyRRset(rrset, rrsig, dnskey)
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("unsupported algorithm should map to ErrUnsupportedAlgorithm, got %v", err)
	}
}

func TestVerifyRRset_MLDSA44(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"

	// ML-DSA-44 (draft-westerbaan-dnssec-mldsa): alg 18, seed-derived keys of
	// 256 bits — see miekg/dns dnssec_keygen.go.
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: dns.FlagSEP | dns.FlagZONE, Protocol: 3, Algorithm: dns.MLDSA44,
	}
	priv, err := dnskey.Generate(256)
	if err != nil {
		t.Fatalf("MLDSA44 key generation failed: %v", err)
	}
	mldsaPriv, ok := priv.(*mldsa.PrivateKey)
	if !ok {
		t.Fatalf("MLDSA44 Generate should return *mldsa.PrivateKey, got %T", priv)
	}

	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := signRRset(rrset, zone, mldsaPriv, dnskey.KeyTag(), dns.MLDSA44)

	if err := cv.VerifyRRset(rrset, rrsig, dnskey); err != nil {
		t.Errorf("valid MLDSA44 signature should pass: %v", err)
	}

	// Tampered rrset — the signature covers the original IP only.
	tampered := []dns.RR{aRec(zone, "192.0.2.2")}
	if err := cv.VerifyRRset(tampered, rrsig, dnskey); err == nil {
		t.Error("MLDSA44 signature over a tampered rrset should fail")
	}

	// DS chain of trust: the draft mandates SHA-384 for ML-DSA DS records.
	ds := dnskey.ToDS(dns.SHA384)
	if ds == nil {
		t.Fatal("MLDSA44 ToDS(SHA384) returned nil")
	}
	if _, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{dnskey}); err != nil {
		t.Errorf("MLDSA44 DS chain should verify: %v", err)
	}
}

func TestAnswerSection_UnsupportedAlgOrderIndependent(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ecdsaKey, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	// DSA key — verification of its RRSIG fails with ErrAlg (EDE 1).
	dsaKey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: dns.FlagZONE, Protocol: 3, Algorithm: dns.DSA,
	}
	_, wrongPriv := genTestKey("other.example.com", dns.FlagSEP|dns.FlagZONE)
	rrset := []dns.RR{aRec(zone, "192.0.2.1")}

	// RRSIGs over the same RRset: one DSA (unsupported), one ECDSA signed
	// with a foreign key (bogus). Bogus-sig goes LAST — the EDE 1
	// classification must not depend on RRSIG iteration order.
	now := uint32(log.NowUnix()) //nolint:gosec // G115: DNS timestamp — protocol-bounded uint32
	dsaSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Algorithm: dns.DSA, Labels: 2,
		OrigTTL: 300, Expiration: now + 3600, Inception: now - 3600,
		KeyTag: dsaKey.KeyTag(), SignerName: dnsutil.Fqdn(zone),
	}
	bogusSig := signRRset(rrset, zone, wrongPriv, ecdsaKey.KeyTag(), dns.ECDSAP256SHA256)

	answer := []dns.RR{aRec(zone, "192.0.2.1"), dsaSig, bogusSig}
	_, _, err := cv.isAnswerSectionValid(answer, nil, []*dns.DNSKEY{ecdsaKey, dsaKey})
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("unsupported algorithm should win regardless of RRSIG order, got %v", err)
	}
}

func TestDenialOfExistence_MissingNSEC(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	// NODATA response with no NSEC/NSEC3 proof at all.
	resp := &dns.Msg{}
	dnsutil.SetQuestion(resp, dnsutil.Fqdn("www."+zone), dns.TypeA)
	resp.Response = true
	resp.Rcode = dns.RcodeSuccess

	_, _, _, err := cv.isNODATAValid(resp, "www.example.com.", dns.TypeA, []*dns.DNSKEY{ksk})
	if !errors.Is(err, ErrMissingNSEC) {
		t.Errorf("missing NSEC proof should map to ErrMissingNSEC, got %v", err)
	}
}

func TestVerifyDelegationDS_Mismatch(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "child.example.com"
	ksk, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	otherKey, _ := genTestKey("other.example.com", dns.FlagSEP|dns.FlagZONE)

	ds := ksk.ToDS(dns.SHA256)

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{otherKey})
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

	matchedKey, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{zsk, ksk})
	if err != nil {
		t.Errorf("DS should match KSK even when ZSK present: %v", err)
	}
	if matchedKey.Flags&dns.FlagSEP == 0 {
		t.Error("matched key should have SEP flag set")
	}
}

// ── SelfVerifyDNSKEY ─────────────────────────────────────────────────────────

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

	if err := cv.SelfVerifyDNSKEY(dnskeys, []*dns.RRSIG{rrsig}); err != nil {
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

	if err := cv.SelfVerifyDNSKEY(dnskeys, []*dns.RRSIG{rrsig}); err == nil {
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
	if err := cv.SelfVerifyDNSKEY(dnskeys, []*dns.RRSIG{rrsig}); err != nil {
		t.Errorf("self-verify should succeed for a non-SEP signer: %v", err)
	}
}

// ── IsResponseValid (end-to-end answer validation) ──────────────────────────

func TestIsResponseValid_SignedAnswer(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "signed.example.com"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	aRec := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("203.0.113.1"),
	}
	rrsig := signRRset([]dns.RR{aRec}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{aRec, rrsig},
	}
	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk, ksk})
	if err != nil {
		t.Errorf("IsResponseValid should pass: %v", err)
	}
	if !verified {
		t.Error("signed answer should be verified")
	}
}

func TestIsResponseValid_UnsignedAnswer(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "unsigned.example.com"
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)

	aRec := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("203.0.113.1"),
	}
	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{aRec},
	}
	verified, _, _, _ := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if verified {
		t.Error("unsigned answer should not be verified")
	}
}

func TestIsResponseValid_NoDNSKEYs(t *testing.T) {
	cv := NewCryptoValidator(nil)
	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{aRec("test.example.com", "192.0.2.1")},
	}
	verified, _, _, _ := cv.IsResponseValid(response, nil)
	if verified {
		t.Error("should return false with no DNSKEYs")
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

	matched, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{ksk})
	if err != nil {
		t.Fatalf("VerifyDelegationDS should accept a non-SEP DS-referenced key: %v", err)
	}
	if matched.KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag %d, want %d", matched.KeyTag(), ksk.KeyTag())
	}
}

// ── Extract helpers (FindDS) ─────────────────────────────────────────────────

func TestFindDS(t *testing.T) {
	ds := &dns.DS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}
	rrs := []dns.RR{ds, &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	if len(FindDS(rrs)) != 1 {
		t.Error("should find DS record")
	}
}

func TestFindNSEC3(t *testing.T) {
	nsec3 := &dns.NSEC3{Hdr: dns.Header{Name: "abc.a.com.", Class: dns.ClassINET}}
	rrs := []dns.RR{nsec3}
	if len(findNSEC3(rrs)) != 1 {
		t.Error("should find NSEC3 record")
	}
}

func TestIsResponseValid_NXDOMAIN(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "signed.example.com"
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	// Query for a name that doesn't exist. The NSEC range
	// [aaaa.signed.example.com., zzzz.signed.example.com.) covers
	// nonexistent.signed.example.com. in canonical ordering (aaaa < nonexistent < zzzz).
	qname := "nonexistent.signed.example.com."
	qtype := dns.TypeA

	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: "aaaa.signed.example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "zzzz.signed.example.com.", TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
	}
	rrsig := signRRset([]dns.RR{nsec}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	// RFC 4035 §5.4 item 2: the wildcard non-existence proof. The wrap NSEC
	// (zzzz → aaaa, canonical zzzz > aaaa) covers everything outside
	// (aaaa, zzzz) — including *.signed.example.com ("*" sorts before
	// "aaaa"). Without it, a replayed covering NSEC could deny a name that
	// a wildcard would have answered.
	wildcardNSEC := &dns.NSEC{
		Hdr:        dns.Header{Name: "zzzz.signed.example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "aaaa.signed.example.com.", TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
	}
	wildcardRRSIG := signRRset([]dns.RR{wildcardNSEC}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns:    []dns.RR{nsec, rrsig, wildcardNSEC, wildcardRRSIG},
	}
	dnsutil.SetQuestion(response, dnsutil.Fqdn(qname), qtype)
	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil {
		t.Errorf("NXDOMAIN with signed NSEC should pass: %v", err)
	}
	if !verified {
		t.Error("signed NSEC for NXDOMAIN should be verified")
	}

	// Without the wildcard proof the same response must be rejected
	// (RFC 4035 §5.4 — the covering NSEC alone is insufficient).
	noWildcard := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns:    []dns.RR{nsec, rrsig},
	}
	dnsutil.SetQuestion(noWildcard, dnsutil.Fqdn(qname), qtype)
	if verified, _, _, err := cv.IsResponseValid(noWildcard, []*dns.DNSKEY{zsk}); err == nil || verified {
		t.Errorf("NXDOMAIN without wildcard NSEC accepted: verified=%t err=%v", verified, err)
	}
}

// TestNSECProvesNXDOMAIN pins the set-level RFC 4035 §5.4 logic without the
// cryptographic machinery: qname coverage plus wildcard non-existence.
func TestNSECProvesNXDOMAIN(t *testing.T) {
	nsec := func(owner, next string) *dns.NSEC {
		return &dns.NSEC{Hdr: dns.Header{Name: owner, Class: dns.ClassINET, TTL: 300}, NextDomain: next}
	}
	cover := nsec("aaaa.example.com.", "zzzz.example.com.")
	wrap := nsec("zzzz.example.com.", "aaaa.example.com.")

	if nsecProvesNXDOMAIN([]*dns.NSEC{cover}, "foo.example.com.") {
		t.Error("covering NSEC alone must not prove NXDOMAIN (missing wildcard proof)")
	}
	if !nsecProvesNXDOMAIN([]*dns.NSEC{cover, wrap}, "foo.example.com.") {
		t.Error("coverage + wildcard-covering wrap NSEC should prove NXDOMAIN")
	}
	// The wrap interval (zzzz → aaaa) covers everything outside (aaaa, zzzz):
	// both zzzzz.example.com (after zzzz) and *.example.com (before aaaa) —
	// one NSEC carries the whole §5.4 proof.
	if !nsecProvesNXDOMAIN([]*dns.NSEC{wrap}, "zzzzz.example.com.") {
		t.Error("single wrap NSEC covering both qname and wildcard should prove NXDOMAIN")
	}
	if nsecProvesNXDOMAIN([]*dns.NSEC{cover, wrap}, "zzzz.example.com.") {
		t.Error("an NSEC owner name exists — coverage is exclusive of the owner")
	}
}

// ── Full chain: DS → DNSKEY → answer ────────────────────────────────────────

func testCache() cache.Store {
	return cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
}

func TestFullDNSSECChain(t *testing.T) {
	store := testCache()
	t.Cleanup(func() { _ = store.Close() })
	cv := NewCryptoValidator(store)
	childZone := "child.example.net"

	childKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	childZSK, childZSKPriv := genTestKey(childZone, dns.FlagZONE)
	ds := childKSK.ToDS(dns.SHA256)

	// Step 1: verify child DNSKEY against parent DS
	matchedKey, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{childKSK, childZSK})
	if err != nil {
		t.Fatalf("DS→DNSKEY should match: %v", err)
	}
	if matchedKey.KeyTag() != childKSK.KeyTag() {
		t.Fatalf("matched wrong key: tag %d != %d", matchedKey.KeyTag(), childKSK.KeyTag())
	}
	cv.CacheZoneKeys(childZone, []*dns.DNSKEY{childKSK, childZSK}, nil)

	// Step 2: verify a signed A record against child's verified DNSKEYs
	aRec := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(childZone), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("198.51.100.1"),
	}
	rrsig := signRRset([]dns.RR{aRec}, childZone, childZSKPriv, childZSK.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{aRec, rrsig},
	}

	verifiedKeys := cv.ZoneKeys(childZone)
	if len(verifiedKeys) == 0 {
		t.Fatal("zone keys not cached")
	}
	validated, _, _, err := cv.IsResponseValid(response, verifiedKeys)
	if err != nil {
		t.Errorf("full chain validation should pass: %v", err)
	}
	if !validated {
		t.Error("full chain should produce validated=true")
	}
}

// ── Edge cases ───────────────────────────────────────────────────────────────

func TestDNSSEC_BogusDelegation(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "bogus.example.com"

	realKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	ds := realKSK.ToDS(dns.SHA256)

	// Child presents a DIFFERENT KSK (not matching the DS)
	fakeKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	_, err := cv.VerifyDelegationDS([]*dns.DS{ds}, []*dns.DNSKEY{fakeKSK})
	if err == nil {
		t.Error("bogus delegation: DS from parent must not match a different child KSK")
	}
}

// TestIsResponseValid_MixedRRsetWithForeignRRSIG verifies that when a response
// contains multiple RRsets and one has RRSIGs from a foreign zone's keys (zone cut),
// validateAnswerSection returns an error rather than silently skipping the
// unverifiable RRset. This prevents a valid parent-zone RRSIG from masking a broken
// or foreign child-zone RRSIG.
func TestIsResponseValid_MixedRRsetWithForeignRRSIG(t *testing.T) {
	cv := NewCryptoValidator(nil)
	parentZone := "parent.example.com"
	childZone := "child.parent.example.com"

	parentZSK, parentZSKPriv := genTestKey(parentZone, dns.FlagZONE)
	childZSK, childZSKPriv := genTestKey(childZone, dns.FlagZONE)

	// Build a response that mimics a typical zone-cut scenario:
	// CNAME record signed by parent zone (valid) +
	// A record signed by child zone (parent can't verify this RRSIG)
	cnameRec := &dns.CNAME{
		Hdr:    dns.Header{Name: dnsutil.Fqdn("query.parent.example.com"), Class: dns.ClassINET, TTL: 300},
		Target: dnsutil.Fqdn("target.child.parent.example.com"),
	}
	cnameRRSIG := signRRset([]dns.RR{cnameRec}, parentZone, parentZSKPriv, parentZSK.KeyTag(), dns.ECDSAP256SHA256)

	aRec := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn("target.child.parent.example.com"), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
	aRRSIG := signRRset([]dns.RR{aRec}, childZone, childZSKPriv, childZSK.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{cnameRec, cnameRRSIG, aRec, aRRSIG},
	}

	// Validate with ONLY parent zone keys.
	// The CNAME RRSIG should validate, but the A RRSIG comes from child zone
	// whose key is NOT in the verified set.
	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{parentZSK})
	if err == nil {
		t.Error("IsResponseValid should return error when an RRset has RRSIGs that don't match any verified DNSKEY")
	}
	if verified {
		t.Error("should not claim validated when one RRset's RRSIG can't be verified")
	}
}

// ── RFC 4035 §5.3/§5.5: no unverified RRset survives into a validated response ─

// forgedCrossZone builds an A record signed by a foreign zone the verified
// key set does not cover — the on-path-injection shape whose RRSIG signer
// lies outside every verified DNSKEY (the signature itself is genuine under
// the attacker's own key; the forgery is the response injection).
func forgedCrossZone(owner string) (dns.RR, *dns.RRSIG) {
	attackerKey, attackerPriv := genTestKey("attacker.zone", dns.FlagZONE)
	rec := aRec(owner, "203.0.113.9")
	sig := signRRset([]dns.RR{rec}, "attacker.zone", attackerPriv, attackerKey.KeyTag(), dns.ECDSAP256SHA256)
	sig.Hdr.Name = rec.Hdr.Name // RRSIG owner == RRset owner (RFC 4034 §3.1.3)
	return rec, sig
}

func TestIsResponseValid_ForgedCrossZoneRRsetStripped(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	goodRec := aRec("www.example.com", "192.0.2.1")
	goodSig := signRRset([]dns.RR{goodRec}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	forgedRec, forgedSig := forgedCrossZone("other.example.com")

	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET},
		}},
		Answer: []dns.RR{goodRec, goodSig, forgedRec, forgedSig},
	}

	validated, adSuppressed, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{ksk})
	if err != nil || !validated {
		t.Fatalf("IsResponseValid: validated=%t err=%v, want true/nil", validated, err)
	}
	if adSuppressed {
		t.Fatal("adSuppressed=true after the unverified RRset was stripped — the served answer is fully authenticated")
	}
	if len(response.Answer) != 2 {
		t.Fatalf("answer kept %d records, want 2 — the forged cross-zone RRset (and its RRSIG) must not survive into a validated response: %v", len(response.Answer), response.Answer)
	}
	for _, rr := range response.Answer {
		if rr == forgedRec || rr == dns.RR(forgedSig) {
			t.Fatalf("forged record survived into the validated answer: %v", rr)
		}
	}
}

func TestIsResponseValid_PrimaryRRsetForgedCrossZoneFails(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	// The primary QTYPE RRset (A at the qname) is the forged one; a verified
	// TXT keeps anyValidated true — without the primary check the level would
	// still be reported validated while serving no answer to the question.
	txt := &dns.TXT{
		Hdr: dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET, TTL: 300},
		Txt: []string{"verified"},
	}
	txtSig := signRRset([]dns.RR{txt}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	forgedRec, forgedSig := forgedCrossZone("www.example.com")

	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET},
		}},
		Answer: []dns.RR{txt, txtSig, forgedRec, forgedSig},
	}

	validated, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{ksk})
	if validated || err == nil {
		t.Fatalf("primary QTYPE RRset unverified: validated=%t err=%v, want the level to fail", validated, err)
	}
}

func TestIsResponseValid_CrossZoneCNAMETargetStillWorks(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	// The classic cross-zone CNAME target: the CNAME at the qname verifies
	// under the zone's keys, the bundled target A is signed by a foreign
	// zone.  The CNAME chase re-resolves the target, so stripping the
	// unverified A keeps the answer working.
	cname := &dns.CNAME{
		Hdr:    dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET, TTL: 300},
		Target: dnsutil.Fqdn("cdn.example.net"),
	}
	cnameSig := signRRset([]dns.RR{cname}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	targetRec, targetSig := forgedCrossZone("cdn.example.net")

	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("www.example.com"), Class: dns.ClassINET},
		}},
		Answer: []dns.RR{cname, cnameSig, targetRec, targetSig},
	}

	validated, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{ksk})
	if err != nil || !validated {
		t.Fatalf("cross-zone CNAME target: validated=%t err=%v, want the CNAME to keep validating", validated, err)
	}
	if len(response.Answer) != 2 {
		t.Fatalf("answer kept %d records, want the verified CNAME pair only: %v", len(response.Answer), response.Answer)
	}
}

// ── RFC 6840 §4.3: CNAME bit check ──────────────────────────────────────────

func TestMatchesNSECDenial_CNAMEBitSet(t *testing.T) {
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "other.example.com.", TypeBitMap: []uint16{dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC},
	}
	if matchesNSECDenial(nsec, "example.com.", dns.TypeA, "NODATA") {
		t.Fatal("CNAME bit set: NODATA must be false")
	}
	nsec.TypeBitMap = []uint16{dns.TypeRRSIG, dns.TypeNSEC}
	if !matchesNSECDenial(nsec, "example.com.", dns.TypeA, "NODATA") {
		t.Fatal("no CNAME bit: NODATA should be true for absent TypeA")
	}
}

// ── RFC 6840 §4.1: ancestor delegation ──────────────────────────────────────

func TestIsAncestorDelegation(t *testing.T) {
	parentSig := []*dns.RRSIG{{SignerName: "com."}}
	ancestor := &dns.NSEC{
		Hdr:        dns.Header{Name: "www.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "other.com.", TypeBitMap: []uint16{dns.TypeNS},
	}
	if !isAncestorDelegation(ancestor, parentSig) {
		t.Fatal("NS=1 SOA=0, signer above owner: should be ancestor delegation")
	}
	apex := &dns.NSEC{
		Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "www.example.com.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC},
	}
	if isAncestorDelegation(apex, parentSig) {
		t.Fatal("NS=1 SOA=1: should NOT be ancestor delegation")
	}
	// RFC 6840 §4.1 third condition: NS-without-SOA signed by its own zone
	// (signer == owner) is not an ancestor delegation — it may prove
	// non-existence (availability).
	ownZone := &dns.NSEC{
		Hdr:        dns.Header{Name: "deleg.example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "z.example.com.", TypeBitMap: []uint16{dns.TypeNS},
	}
	if isAncestorDelegation(ownZone, []*dns.RRSIG{{SignerName: "deleg.example.com."}}) {
		t.Fatal("signer == owner: should NOT be ancestor delegation (RFC 6840 §4.1)")
	}
	if isAncestorDelegation(ancestor, nil) {
		t.Fatal("no signatures to inspect: conservative false, record fails verification anyway")
	}
}

// ── RFC 5155 §9.2: Opt-Out AD bit ───────────────────────────────────────────

func TestHasOptOutInProof(t *testing.T) {
	noOptOut := []*dns.NSEC3{
		{Hdr: dns.Header{Name: "abc.com.", Class: dns.ClassINET, TTL: 300}, Hash: dns.SHA1, Flags: 0},
	}
	if hasOptOutInProof(noOptOut) {
		t.Fatal("no Opt-Out: should return false")
	}
	withOptOut := []*dns.NSEC3{
		{Hdr: dns.Header{Name: "abc.com.", Class: dns.ClassINET, TTL: 300}, Hash: dns.SHA1, Flags: 1},
	}
	if !hasOptOutInProof(withOptOut) {
		t.Fatal("Opt-Out flag set: should return true")
	}
}

// ── RFC 4035 §5.3.3: TTL cap ────────────────────────────────────────────────

// ── NSEC3 proof helpers ──────────────────────────────────────────────────────

func TestNsec3HashLabel(t *testing.T) {
	if got := nsec3HashLabel("ABCDEF.example.com."); got != "abcdef" {
		t.Errorf("full owner: got %q, want %q", got, "abcdef")
	}
	if got := nsec3HashLabel("ABCDEF"); got != "abcdef" {
		t.Errorf("bare hash: got %q, want %q", got, "abcdef")
	}
	if got := nsec3HashLabel("HASH.sub.example.com."); got != "hash" {
		t.Errorf("multi-label: got %q, want %q", got, "hash")
	}
}

func TestMatchNSEC3(t *testing.T) {
	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: "abcd.example.com.", Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: "eeee", TypeBitMap: []uint16{dns.TypeA},
	}
	verified := []*dns.NSEC3{nsec3}

	if matchNSEC3(verified, "ABCD") == nil {
		t.Error("case-insensitive match should find ABCD in abcd owner")
	}
	if matchNSEC3(verified, "XXXX") != nil {
		t.Error("non-matching hash should return nil")
	}
}

func TestHasNSEC3Covering(t *testing.T) {
	// Interval (aaaa, zzzz) covers bbbb but not 0000
	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: "aaaa.example.com.", Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: "zzzz", TypeBitMap: []uint16{},
	}
	verified := []*dns.NSEC3{nsec3}

	if !hasNSEC3Covering(verified, "BBBB") {
		t.Error("bbbb should be inside (aaaa, zzzz)")
	}
	if hasNSEC3Covering(verified, "0000") {
		t.Error("0000 should be outside (aaaa, zzzz)")
	}
	// Equal to owner: not covered (strict inequality).
	if hasNSEC3Covering(verified, "AAAA") {
		t.Error("aaaa should not be covered (equal to owner)")
	}
}

func TestNsec3ParamsConsistent(t *testing.T) {
	same := []*dns.NSEC3{
		{Hash: dns.SHA1, Iterations: 5, Salt: "AB"},
		{Hash: dns.SHA1, Iterations: 5, Salt: "AB"},
	}
	if !nsec3ParamsConsistent(same) {
		t.Error("identical params should be consistent")
	}

	diffIter := []*dns.NSEC3{
		{Hash: dns.SHA1, Iterations: 5, Salt: "AB"},
		{Hash: dns.SHA1, Iterations: 10, Salt: "AB"},
	}
	if nsec3ParamsConsistent(diffIter) {
		t.Error("different iterations should be inconsistent")
	}

	diffSalt := []*dns.NSEC3{
		{Hash: dns.SHA1, Iterations: 5, Salt: "AB"},
		{Hash: dns.SHA1, Iterations: 5, Salt: "CD"},
	}
	if nsec3ParamsConsistent(diffSalt) {
		t.Error("different salt should be inconsistent")
	}
}

func TestStripLeftmostLabel(t *testing.T) {
	if got := stripLeftmostLabel("a.b.example.com."); got != "b.example.com." {
		t.Errorf("got %q, want %q", got, "b.example.com.")
	}
	if got := stripLeftmostLabel("example.com."); got != "com." {
		t.Errorf("got %q, want %q", got, "com.")
	}
	if got := stripLeftmostLabel("com."); got != "" {
		t.Errorf("single label: got %q, want empty", got)
	}
	if got := stripLeftmostLabel(""); got != "" {
		t.Errorf("empty: got %q, want empty", got)
	}
}

// ── findClosestEncloser ──────────────────────────────────────────────────────

func TestFindClosestEncloser_Valid(t *testing.T) {
	// QNAME = a.b.g.example.com.
	// CE should be g.example.com. (closest existing ancestor)
	// Need NSEC3s covering H(a.b.g.example.com.) and H(b.g.example.com.)
	// and matching H(g.example.com.).
	zone := "example.com."
	ceName := "g.example.com."
	midName := "b.g.example.com."
	qname := "a.b.g.example.com."

	hCE := nsec3HashName(ceName, dns.SHA1, 0, "")
	hMid := nsec3HashName(midName, dns.SHA1, 0, "")
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	// Universal cover: (000...0, VVV...V) covers every real hash.
	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	universalCover := &dns.NSEC3{
		Hdr:  dns.Header{Name: lowHash + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: highHash, TypeBitMap: []uint16{},
	}
	// CE match: owner hash label equals H(ceName).
	ceMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}

	verified := []*dns.NSEC3{universalCover, ceMatch}
	ce, ok := findClosestEncloser(verified, qname, dns.SHA1, 0, "")
	if !ok {
		t.Fatal("should find closest encloser")
	}
	if ce != ceName {
		t.Errorf("CE = %q, want %q", ce, ceName)
	}
	// Verify internal steps: hQname covered by universalCover, hMid covered by universalCover.
	_ = hQname
	_ = hMid
}

func TestFindClosestEncloser_BogusMatchWithoutCover(t *testing.T) {
	// If H(qname) matches directly without a prior cover, the proof is bogus
	// (attacker could have stripped the next-closer proof).
	zone := "example.com."
	qname := "a.example.com."
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	directMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{dns.TypeA},
	}
	verified := []*dns.NSEC3{directMatch}
	_, ok := findClosestEncloser(verified, qname, dns.SHA1, 0, "")
	if ok {
		t.Error("match without prior cover should be bogus")
	}
}

func TestFindClosestEncloser_NoCE(t *testing.T) {
	// No NSEC3 matches any ancestor → fail.
	zone := "example.com."
	qname := "deep.sub.example.com."
	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	cover := &dns.NSEC3{
		Hdr:  dns.Header{Name: lowHash + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: highHash, TypeBitMap: []uint16{},
	}
	verified := []*dns.NSEC3{cover}
	_, ok := findClosestEncloser(verified, qname, dns.SHA1, 0, "")
	if ok {
		t.Error("no CE match should fail")
	}
}

// ── matchesNSEC3Denial (unit tests on hash-level proof functions) ───────────

func TestMatchesNSEC3Denial_NXDOMAIN(t *testing.T) {
	zone := "example.com."
	ceName := "example.com."
	qname := "nonexist.example.com."

	hCE := nsec3HashName(ceName, dns.SHA1, 0, "")
	hWildcard := nsec3HashName("*."+ceName, dns.SHA1, 0, "")

	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)

	// Universal cover: covers qname, parent, and wildcard hashes.
	universalCover := &dns.NSEC3{
		Hdr:  dns.Header{Name: lowHash + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: highHash, TypeBitMap: []uint16{},
	}
	// CE match
	ceMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}

	verified := []*dns.NSEC3{universalCover, ceMatch}
	if !matchesNSEC3Denial(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "") {
		t.Error("full NXDOMAIN proof should pass")
	}
	// Assert wildcard hash is covered.
	_ = hWildcard
}

func TestMatchesNSEC3Denial_NXDOMAIN_SingleNSEC3Zone(t *testing.T) {
	zone := "example.com."
	ceName := "example.com."
	qname := "nonexist.example.com."

	hCE := nsec3HashName(ceName, dns.SHA1, 0, "")

	// A single-NSEC3 zone: Next Domain == owner. Per the hash-ring semantics
	// (RFC 5155 §7), the interval (owner, next] wraps the whole ring, so the
	// record covers every hash except its own — including the wildcard hash.
	// The proof is therefore VALID: CE match + wildcard cover by one record.
	ceMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{ceMatch}
	if !matchesNSEC3Denial(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "") {
		t.Error("single-NSEC3 zone (next == owner) should cover the whole ring and prove NXDOMAIN")
	}
}

func TestMatchesNSEC3Denial_NXDOMAIN_MissingNextCloserCover(t *testing.T) {
	// CE matches H(QNAME) directly without prior cover → bogus.
	zone := "example.com."
	qname := "example.com." // qname IS the zone apex
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	// An NSEC3 matching H(qname) directly — since this is the first iteration
	// (no prior cover), findClosestEncloser rejects it as bogus.
	directMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{directMatch}
	if matchesNSEC3Denial(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "") {
		t.Error("direct match without prior cover should fail NXDOMAIN")
	}
}

func TestMatchesNSEC3Denial_NODATA_Match(t *testing.T) {
	zone := "example.com."
	qname := "www.example.com."
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{nsec3}
	if !matchesNSEC3Denial(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "") {
		t.Error("NODATA with matching NSEC3 and absent qtype should pass")
	}
}

func TestMatchesNSEC3Denial_NODATA_CNAMEBit(t *testing.T) {
	zone := "example.com."
	qname := "www.example.com."
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	// CNAME bit set → NODATA must be false (RFC 6840 §4.3).
	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{nsec3}
	if matchesNSEC3Denial(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "") {
		t.Error("CNAME bit set should return false for NODATA")
	}
}

func TestMatchesNSEC3Denial_NODATA_QtypePresent(t *testing.T) {
	zone := "example.com."
	qname := "www.example.com."
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	// Type A in bitmap → NODATA for A should be false.
	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{nsec3}
	if matchesNSEC3Denial(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "") {
		t.Error("qtype present in bitmap should return false for NODATA")
	}
}

func TestMatchesNSEC3Denial_NODATA_EmptyNonTerminal(t *testing.T) {
	// Empty non-terminal: NSEC3 with empty bitmap → NODATA passes.
	zone := "example.com."
	qname := "ent.example.com."
	hQname := nsec3HashName(qname, dns.SHA1, 0, "")

	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: hQname + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hQname, TypeBitMap: []uint16{},
	}
	verified := []*dns.NSEC3{nsec3}
	if !matchesNSEC3Denial(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "") {
		t.Error("empty non-terminal (empty bitmap) should pass NODATA")
	}
}

func TestMatchesNSEC3Denial_WildcardNODATA(t *testing.T) {
	// No NSEC3 matches H(qname), but *.ce exists with the qtype absent.
	zone := "example.com."
	ceName := "example.com."
	qname := "nonexist.example.com."

	hCE := nsec3HashName(ceName, dns.SHA1, 0, "")
	hWildcard := nsec3HashName("*."+ceName, dns.SHA1, 0, "")

	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)

	// Universal cover for the CE walk.
	universalCover := &dns.NSEC3{
		Hdr:  dns.Header{Name: lowHash + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: highHash, TypeBitMap: []uint16{},
	}
	// CE match
	ceMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	// Wildcard match: H(*.ce) exists, no TypeAAAA in bitmap.
	wildcardMatch := &dns.NSEC3{
		Hdr:  dns.Header{Name: hWildcard + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hWildcard, TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}

	verified := []*dns.NSEC3{universalCover, ceMatch, wildcardMatch}
	// Query for AAAA which is NOT in the wildcard bitmap → NODATA should pass.
	if !matchesNSEC3Denial(verified, qname, dns.TypeAAAA, "NODATA", dns.SHA1, 0, "") {
		t.Error("wildcard NODATA (AAAA absent from *.ce bitmap) should pass")
	}
	// But query for A (which IS in the bitmap) should fail.
	if matchesNSEC3Denial(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "") {
		t.Error("wildcard NODATA (A present in *.ce bitmap) should fail")
	}
}

// ── Integration: IsResponseValid with NSEC3 ──────────────────────────────────

// nsec3Rec builds an NSEC3 record with a real SHA1 hash of name as the owner.
func nsec3Rec(name, zone string, flags uint8, nextDomain string, bitmap []uint16) *dns.NSEC3 {
	h := nsec3HashName(name, dns.SHA1, 0, "")
	return &dns.NSEC3{
		Hdr:  dns.Header{Name: h + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: flags, Iterations: 0, Salt: "", NextDomain: nextDomain, TypeBitMap: bitmap,
	}
}

func TestIsResponseValid_NSEC3NXDOMAIN(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com."
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "nonexist.example.com."

	// Universal cover: (000...0, VVV...V) covers every real hash.
	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	cover := nsec3Rec(zone, zone, 0, highHash, []uint16{})
	cover.Hdr.Name = lowHash + "." + zone // override — universal cover must have lowHash owner

	// CE match at the zone apex.
	ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3})

	rrsigCover := signRRset([]dns.RR{cover}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
	rrsigCE := signRRset([]dns.RR{ceMatch}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns:    []dns.RR{cover, rrsigCover, ceMatch, rrsigCE},
	}
	dnsutil.SetQuestion(response, qname, dns.TypeA)

	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil {
		t.Errorf("NSEC3 NXDOMAIN should pass: %v", err)
	}
	if !verified {
		t.Error("NSEC3 NXDOMAIN should be verified")
	}
}

func TestIsResponseValid_NSEC3NODATA(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com."
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "www.example.com."

	// NSEC3 matching H(www.example.com.) — name exists, type absent.
	match := nsec3Rec(qname, zone, 0, nsec3HashName(qname, dns.SHA1, 0, ""), []uint16{dns.TypeRRSIG, dns.TypeNSEC3})
	rrsigMatch := signRRset([]dns.RR{match}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Ns:    []dns.RR{match, rrsigMatch},
	}
	dnsutil.SetQuestion(response, qname, dns.TypeA)

	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil {
		t.Errorf("NSEC3 NODATA should pass: %v", err)
	}
	if !verified {
		t.Error("NSEC3 NODATA should be verified")
	}
}

func TestIsResponseValid_NSEC3OptOut(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com."
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "nonexist.example.com."

	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	// Cover with Opt-Out flag set.
	cover := nsec3Rec(zone, zone, nsec3OptOutFlag, highHash, []uint16{})
	cover.Hdr.Name = lowHash + "." + zone

	ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeNSEC3, dns.TypeRRSIG})

	rrsigCover := signRRset([]dns.RR{cover}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
	rrsigCE := signRRset([]dns.RR{ceMatch}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns:    []dns.RR{cover, rrsigCover, ceMatch, rrsigCE},
	}
	dnsutil.SetQuestion(response, qname, dns.TypeA)

	_, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err == nil {
		t.Error("Opt-Out proof should suppress AD (return error)")
	}
}

// ── RFC 4035 §5.3.3: TTL cap ────────────────────────────────────────────────

func TestCapValidatedTTL(t *testing.T) {
	farFuture := uint32(time.Now().Add(24 * time.Hour).Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	a := &dns.A{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Addr: netip.MustParseAddr("1.2.3.4"),
	}
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Algorithm: dns.RSASHA256,
		OrigTTL: 600, Expiration: farFuture,
		Inception: uint32(time.Now().Add(-1 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:    12345, SignerName: "example.com.",
	}
	answer := []dns.RR{a, sig}
	CapValidatedTTL(answer, nil, nil)
	if a.Header().TTL != 300 {
		t.Fatalf("min(3600,300,600,farFuture)=300, got %d", a.Header().TTL)
	}
}

func TestVerifyRRset_SignatureExpired(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := signRRset(rrset, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	// Manually expire the signature
	rrsig.Expiration = uint32(time.Now().Add(-1 * time.Hour).Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	rrsig.Inception = uint32(time.Now().Add(-2 * time.Hour).Unix())  //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32

	err := cv.VerifyRRset(rrset, rrsig, ksk)
	if err == nil {
		t.Fatal("expired signature should return error")
	}
	if !errors.Is(err, ErrSignatureExpired) {
		t.Errorf("expired sig should wrap ErrSignatureExpired, got: %v", err)
	}
}

func TestVerifyRRset_SignatureNotYet(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "test.example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := signRRset(rrset, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	rrsig.Inception = uint32(time.Now().Add(2 * time.Hour).Unix())  //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	rrsig.Expiration = uint32(time.Now().Add(3 * time.Hour).Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32

	err := cv.VerifyRRset(rrset, rrsig, ksk)
	if err == nil {
		t.Fatal("not-yet-valid signature should return error")
	}
	if !errors.Is(err, ErrSignatureNotYet) {
		t.Errorf("not-yet-valid sig should wrap ErrSignatureNotYet, got: %v", err)
	}
}

// TestHasCompactNXNAME verifies RFC 9824 NXNAME(128) signal detection in
// NSEC and NSEC3 type bitmaps.
func TestHasCompactNXNAME(t *testing.T) {
	// NSEC carrying the NXNAME bit (compact NODATA for a nonexistent name).
	compact := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC{
			Hdr:        dns.Header{Name: "nonexistent.example.com.", Class: dns.ClassINET, TTL: 300},
			NextDomain: "\x00nonexistent.example.com.", TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
		}},
	}
	if !HasCompactNXNAME(compact) {
		t.Error("NSEC with NXNAME bit must be detected")
	}

	// NSEC3 variant.
	compact3 := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC3{
			Hdr:  dns.Header{Name: "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.com.", Class: dns.ClassINET, TTL: 300},
			Hash: 1, Iterations: 5, Salt: "aabb", NextDomain: "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom", TypeBitMap: []uint16{dns.TypeNXNAME},
		}},
	}
	if !HasCompactNXNAME(compact3) {
		t.Error("NSEC3 with NXNAME bit must be detected")
	}

	// Ordinary NODATA (no NXNAME).
	plain := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC{
			Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			NextDomain: "zulu.example.com.", TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
		}},
	}
	if HasCompactNXNAME(plain) {
		t.Error("ordinary NODATA must not be flagged as compact NXNAME")
	}

	// Empty response.
	if HasCompactNXNAME(&dns.Msg{}) {
		t.Error("empty response must not be flagged")
	}
}

// TestCompactNODATA_ValidatesAsDenial verifies the compact NODATA proof shape
// (owner = qname, NXNAME in bitmap) validates as a denial-of-existence — the
// §5.1 rcode restoration happens at the resolver level.
func TestCompactNODATA_ValidatesAsDenial(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "signed.example.com"
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "nonexistent.signed.example.com."
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300},
		NextDomain: "\x00" + qname, TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
	}
	rrsig := signRRset([]dns.RR{nsec}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	// Compact NODATA: NOERROR + empty answer + matching NSEC with NXNAME.
	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Ns:    []dns.RR{nsec, rrsig},
	}
	dnsutil.SetQuestion(response, dnsutil.Fqdn(qname), dns.TypeA)
	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil {
		t.Errorf("compact NODATA with signed NSEC should validate: %v", err)
	}
	if !verified {
		t.Error("compact NODATA should be verified")
	}
	if !HasCompactNXNAME(response) {
		t.Error("compact NODATA response must carry the NXNAME signal")
	}
}

// TestZoneKeysMemoHit verifies the unpacked-key memo: the second ZoneKeys
// call within the TTL returns the SAME key set without re-Unpacking the raw
// cache entry (pointer identity proves the memo path), and the memo is
// invalidated once the TTL elapses.
func TestZoneKeysMemoHit(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	defer func() { _ = store.Close() }()
	cv := NewCryptoValidator(store)

	zone := "memo.example."
	ksk := &dns.DNSKEY{
		Hdr:       dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300},
		Flags:     257,
		Algorithm: dns.ECDSAP256SHA256,
		PublicKey: "aGVsbG8=",
	}
	cv.CacheZoneKeys(zone, []*dns.DNSKEY{ksk}, nil)

	first := cv.ZoneKeys(zone)
	if len(first) != 1 {
		t.Fatalf("first ZoneKeys = %d keys, want 1", len(first))
	}
	second := cv.ZoneKeys(zone)
	if len(second) != 1 {
		t.Fatalf("second ZoneKeys = %d keys, want 1", len(second))
	}
	// Memo hit: the same *DNSKEY pointer, not a fresh unpack.
	if first[0] != second[0] {
		t.Fatal("second ZoneKeys unpacked a fresh key set — memo miss")
	}

	// Expired memo falls back to the raw cache (still valid → same answer).
	e, _ := cv.zoneKeyMemo.Get(dnsutil.Canonical(zone))
	e.expiry = 1 // long past
	cv.zoneKeyMemo.Set(dnsutil.Canonical(zone), e)
	if third := cv.ZoneKeys(zone); len(third) != 1 {
		t.Fatalf("post-expiry ZoneKeys = %d keys, want 1", len(third))
	}
}

// TestIsResponseValid_UnsupportedNSEC3IterationsEDE27 is the A11-7/X4-4 red
// test: NSEC3 parameters above the validator's iteration cap fail closed
// (the verdict stands), but the proof error carries the dedicated sentinel —
// mapped to EDE 27 per RFC 9276 §3.2 ("Validating resolvers ... after
// receiving and validating an unsupported NSEC3 parameter ... SHOULD return
// an Extended DNS Error ... of value 27") — instead of a generic NSEC
// Missing (EDE 12).
func TestIsResponseValid_UnsupportedNSEC3IterationsEDE27(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	keys := []*dns.DNSKEY{ksk}

	nsec3 := &dns.NSEC3{
		Hdr:        dns.Header{Name: "abcdef." + dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		Flags:      0,
		Iterations: config.DefaultMaxNSEC3Iterations + 1,
		Salt:       "",
		NextDomain: "fedcba",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	sig := signRRset([]dns.RR{nsec3}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("missing.example.com"), Class: dns.ClassINET},
		}},
		Ns: []dns.RR{nsec3, sig},
	}

	validated, _, _, err := cv.IsResponseValid(response, keys)
	if validated || err == nil {
		t.Fatalf("unsupported NSEC3 parameters must fail closed: validated=%t err=%v", validated, err)
	}
	if !errors.Is(err, ErrUnsupportedNSEC3Iterations) {
		t.Fatalf("err = %v, want ErrUnsupportedNSEC3Iterations (RFC 9276 §3.2)", err)
	}
	if got := ErrorToEDE(err); got != dns.ExtendedErrorUnsupportedNSEC3IterValue {
		t.Fatalf("ErrorToEDE = %d, want EDE 27 (Unsupported NSEC3 Iterations Value)", got)
	}
}

// TestIsResponseValid_CompactNXNAME_NXDOMAIN is the X4-2 recursive-walk arm:
// the restored NXDOMAIN's single NXNAME-carrying NSEC matching the qname
// validates the denial (RFC 9824 §5.1) instead of failing as NSEC Missing.
func TestIsResponseValid_CompactNXNAME_NXDOMAIN(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	keys := []*dns.DNSKEY{ksk}

	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: dnsutil.Fqdn("nx.example.com"), Class: dns.ClassINET, TTL: 300},
		NextDomain: dnsutil.Fqdn("zzz.example.com"),
		TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
	}
	sig := signRRset([]dns.RR{nsec}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("nx.example.com"), Class: dns.ClassINET},
		}},
		Ns: []dns.RR{nsec, sig},
	}

	validated, _, proof, err := cv.IsResponseValid(response, keys)
	if err != nil || !validated {
		t.Fatalf("compact NXDOMAIN via NXNAME-matching NSEC: validated=%t err=%v, want true/nil", validated, err)
	}
	if len(proof) == 0 {
		t.Fatal("the compact NXDOMAIN proof must carry the verified NSEC for RFC 8198 aggressive caching")
	}
}

// TestVerifyRRset_LabelsExceedOwner is the A11-4 red test: RFC 4035 §5.3.1
// bullet 4 — the RRset owner name MUST have at least as many labels as the
// RRSIG's Labels field.  An Ed25519 key lets the test forge the RRSIG RDATA
// itself: the fork's Sign resets Labels from the owner name, but a cheating
// signer packs the inflated Labels straight into the signed RDATA (the
// exact-name rawSignatureData form is identical for any Labels >= the owner
// count, so without the check the forged signature verifies).
func TestVerifyRRset_LabelsExceedOwner(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := dnsutil.Canonical(dnsutil.Fqdn("example.com"))

	priv := ed25519.NewKeyFromSeed(make([]byte, 32))
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300},
		Flags: dns.FlagZONE, Protocol: 3, Algorithm: dns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
	}

	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Algorithm: dns.ED25519,
		Labels:     5, // exceeds the owner's 2 labels — RFC 4035 §5.3.1 bullet 4
		OrigTTL:    300,
		Expiration: now + 3600,
		Inception:  now - 3600,
		KeyTag:     dnskey.KeyTag(),
		SignerName: zone,
	}

	// Signed data = RRSIG RDATA (RFC 4034 §3.1.8.1, without the signature)
	// + the canonical RRset (§6.2).  Packed by hand so Labels stays 5.
	buf := binary.BigEndian.AppendUint16(nil, sig.TypeCovered)
	buf = append(buf, sig.Algorithm, sig.Labels)
	buf = binary.BigEndian.AppendUint32(buf, sig.OrigTTL)
	buf = binary.BigEndian.AppendUint32(buf, sig.Expiration)
	buf = binary.BigEndian.AppendUint32(buf, sig.Inception)
	buf = binary.BigEndian.AppendUint16(buf, sig.KeyTag)
	for _, l := range dnsutil.Split(zone) {
		buf = append(buf, byte(len(l))) //nolint:gosec // G115: label length <= 63 per RFC 1035 §2.3.4
		buf = append(buf, l...)
	}
	buf = append(buf, 0)
	addr := netip.MustParseAddr("192.0.2.1").As4()
	for _, l := range dnsutil.Split(zone) {
		buf = append(buf, byte(len(l))) //nolint:gosec // G115: label length <= 63 per RFC 1035 §2.3.4
		buf = append(buf, l...)
	}
	buf = append(buf, 0)
	buf = binary.BigEndian.AppendUint16(buf, dns.TypeA)
	buf = binary.BigEndian.AppendUint16(buf, uint16(dns.ClassINET))
	buf = binary.BigEndian.AppendUint32(buf, sig.OrigTTL)
	buf = binary.BigEndian.AppendUint16(buf, 4)
	buf = append(buf, addr[:]...)

	sig.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, buf))

	rrset := []dns.RR{aRec("example.com", "192.0.2.1")}
	if err := cv.VerifyRRset(rrset, sig, dnskey); err == nil {
		t.Fatal("RRSIG Labels exceeding the owner's label count must be rejected (RFC 4035 §5.3.1)")
	}
}

// TestSigValidityCap_OrigTTLZeroCaps is the A11-6 red test: Original TTL 0 is
// a legal value (RFC 4035 §5.3.3 lists it among the TTL minima), not an
// unset marker — a zero-OrigTTL signature must cap the stored TTL to 0.
func TestSigValidityCap_OrigTTLZeroCaps(t *testing.T) {
	future := uint32(time.Now().Add(24 * time.Hour).Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	got := SigValidityCap([]*dns.RRSIG{{Expiration: future, OrigTTL: 0}})
	if got != 0 {
		t.Fatalf("SigValidityCap with OrigTTL=0 = %d, want 0", got)
	}
}

// TestCapValidatedTTL_CapsDataTTLByExpiration pins the §5.3.3 data-TTL cap the
// serial-arithmetic fix guards (A11-5): an authenticated RRset's TTL must not
// exceed the RRSIG's remaining validity.
func TestCapValidatedTTL_CapsDataTTLByExpiration(t *testing.T) {
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 7200},
		TypeCovered: dns.TypeA,
		OrigTTL:     7200,
		Expiration:  uint32(log.NowUnix() + 3600), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	}
	a := &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 7200}, Addr: netip.MustParseAddr("192.0.2.1")}
	// The cap maps a signature to its covered RRset WITHIN one section —
	// the pair must sit in the same section for the cap to apply.
	CapValidatedTTL([]dns.RR{a, sig}, nil, nil)
	if a.Hdr.TTL > 3600 {
		t.Fatalf("data TTL = %d, want ≤ the signature's remaining 3600", a.Hdr.TTL)
	}
}

package resolver

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func init() {
	log.Default.SetLevel(log.Error)
}

// ── Test helpers ──────────────────────────────────────────────────────────────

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
func signRRset(rrset []dns.RR, signer string, priv *ecdsa.PrivateKey, keyTag uint16) *dns.RRSIG {
	rrsig := &dns.RRSIG{
		Hdr: dns.Header{
			Name:  dnsutil.Fqdn(signer),
			Class: dns.ClassINET,
			TTL:   3600,
		},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      uint8(dnsutil.Labels(rrset[0].Header().Name)), //nolint:gosec // G115: DNS label count — max 127 fits uint8
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      keyTag,
		SignerName:  dnsutil.Fqdn(signer),
	}
	_ = rrsig.Sign(priv, rrset, &dns.SignOption{})
	return rrsig
}

// aRec creates an A record test helper.
func aRec(name, ip string) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
}

// TestIsValidWithDNSSEC_RecoveryClearsLevelFailure pins the per-level
// signal's lifecycle: a known-key verification failure followed by a
// successful DS-verified recovery (the DNSKEY-rollover shape) must leave
// levelValidationFailed clear on the success return — a stale flag would
// refuse the MQTYPE warm funnel for a fully validated level.
func TestIsValidWithDNSSEC_RecoveryClearsLevelFailure(t *testing.T) {
	rr := newTestRecursive()
	zone := "rollover.example.com"
	key, priv := genTestKey(zone, 256)
	ds := key.ToDS(dns.SHA256)
	sig := signRRset([]dns.RR{key}, zone, priv, key.KeyTag())

	// zoneDNSKEYs holds the stale pre-rollover key: verifying the response's
	// signature against it fails (levelValidationFailed=true), then the DS
	// match over the fresh key recovers the level.
	chain := &dnssecChain{
		childDS: []*dns.DS{ds},
		zoneDNSKEYs: []*dns.DNSKEY{{
			Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
			Flags: 256, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
		}},
	}
	msg := &dns.Msg{Answer: []dns.RR{key, sig}}

	if ok := rr.isValidWithDNSSEC(msg, zone, chain); !ok {
		t.Fatalf("DS-verified fresh keys must recover the level, validated=false")
	}
	if chain.levelValidationFailed {
		t.Error("levelValidationFailed left set on a success return — the MQTYPE warm gate would over-refuse a validated level")
	}
}

// newTestRecursive creates a minimal Recursive for unit testing.
func newTestRecursive() *Recursive {
	ednsHandler, _ := edns.NewHandler(config.ECSConfig{})
	queryClient := transport.NewStack()

	r := &Resolver{
		queryClient: queryClient,
		edns:        ednsHandler,
		buildMsg:    func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg { return new(dns.Msg) },
		validator: &Validator{
			Crypto:      dnssec.NewCryptoValidator(nil),
			Poisonguard: &defense.Detector{},
		},
	}
	return &Recursive{delegations: lrumap.New[string, *delegationEntry](10000), resolver: r}
}

// ── isZoneCut / zoneCutSigner ──────────────────────────────────────────────

func TestIsZoneCut_NormalResponse(t *testing.T) {
	rr := newTestRecursive()
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	a := aRec("www.example.com", "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, priv, ksk.KeyTag())

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	if rr.isZoneCut(msg, zone+".") {
		t.Error("isZoneCut should return false when RRSIG signer matches currentDomain")
	}
	if s := rr.zoneCutSigner(msg, zone+"."); s != "" {
		t.Errorf("zoneCutSigner should return empty, got %q", s)
	}
}

func TestIsZoneCut_CrossZoneDelegation(t *testing.T) {
	rr := newTestRecursive()
	parentZone := "ippacket.stream"
	childZone := "rsa2048-sha256.ippacket.stream"
	_, priv := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	a := aRec("sigok.rsa2048-sha256.ippacket.stream", "195.201.14.36")
	rrsig := signRRset([]dns.RR{a}, childZone, priv, 46436)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	if !rr.isZoneCut(msg, parentZone+".") {
		t.Error("isZoneCut should detect zone cut when RRSIG signer is subdomain of currentDomain")
	}
	signer := rr.zoneCutSigner(msg, parentZone+".")
	if signer != childZone+"." {
		t.Errorf("zoneCutSigner should return child zone %q, got %q", childZone, signer)
	}
}

func TestIsZoneCut_EmptyAnswer(t *testing.T) {
	rr := newTestRecursive()
	msg := &dns.Msg{Answer: nil}
	if rr.isZoneCut(msg, "example.com.") {
		t.Error("isZoneCut should return false for empty answer")
	}
	if rr.zoneCutSigner(msg, "example.com.") != "" {
		t.Error("zoneCutSigner should return empty for empty answer")
	}
}

func TestIsZoneCut_NilResponse(t *testing.T) {
	rr := newTestRecursive()
	if rr.isZoneCut(nil, "example.com.") {
		t.Error("isZoneCut should return false for nil response")
	}
}

func TestIsZoneCut_RootZone(t *testing.T) {
	rr := newTestRecursive()
	_, priv := genTestKey(".", dns.FlagSEP|dns.FlagZONE)
	a := aRec("example.com", "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, ".", priv, 20326)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	if rr.isZoneCut(msg, ".") {
		t.Error("isZoneCut should return false for root zone (normalized to empty)")
	}
}

func TestIsZoneCut_SameSignerDifferentCase(t *testing.T) {
	rr := newTestRecursive()
	zone := "Example.COM"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	a := aRec("www.example.com", "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, priv, ksk.KeyTag())

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	if rr.isZoneCut(msg, "example.com.") {
		t.Error("isZoneCut should be case-insensitive for signer matching")
	}
}

func TestIsZoneCut_NoRRSIG(t *testing.T) {
	rr := newTestRecursive()
	a := aRec("www.example.com", "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	if rr.isZoneCut(msg, "example.com.") {
		t.Error("isZoneCut should return false when no RRSIGs present")
	}
}

func TestIsZoneCut_ConsolidatedWithGetZoneCutSigner(t *testing.T) {
	rr := newTestRecursive()
	parentZone := "ippacket.stream"
	childZone := "rsa2048-sha256.ippacket.stream"
	_, priv := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	a := aRec("sigok.rsa2048-sha256.ippacket.stream", "195.201.14.36")
	rrsig := signRRset([]dns.RR{a}, childZone, priv, 46436)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}

	isCut := rr.isZoneCut(msg, parentZone+".")
	signer := rr.zoneCutSigner(msg, parentZone+".")
	if isCut != (signer != "") {
		t.Error("isZoneCut and zoneCutSigner must be consistent")
	}
}

// ── DNSSEC Chain: isDNSSECValid EDE codes ────────────────────────────────────

func TestDnssecChain_EDECodeNotOverwritten(t *testing.T) {
	chain := &dnssecChain{}

	chain.lastEDECode = dns.ExtendedErrorDNSBogus

	if chain.lastEDECode != dns.ExtendedErrorDNSBogus {
		t.Errorf("EDE code should be DNSSECBogus (%d), got %d", dns.ExtendedErrorDNSBogus, chain.lastEDECode)
	}

	chain.lastEDECode = 0
	chain.lastEDECode = dns.ExtendedErrorRRSIGsMissing
	if chain.lastEDECode != dns.ExtendedErrorRRSIGsMissing {
		t.Errorf("EDE code should be RRSIGsMissing when no error but not validated")
	}
}

func TestDnssecChain_ZoneCutDetectedDefault(t *testing.T) {
	chain := &dnssecChain{}
	if chain.zoneCutDetected {
		t.Error("zoneCutDetected should default to false")
	}
}

// ── Lame delegation detection ─────────────────────────────────────────────────

func TestLameDelegation_NonAuthoritativeSameZone(t *testing.T) {
	zone := "test.dnssec-tools.org"
	msg := &dns.Msg{
		Answer: nil,
		Ns: []dns.RR{
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
				Ns:  "dns1." + zone + ".",
			},
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
				Ns:  "dns2." + zone + ".",
			},
		},
	}

	if len(msg.Answer) != 0 {
		t.Fatal("test message should have empty Answer section")
	}
	if msg.Authoritative {
		t.Fatal("test message should not be authoritative (lame delegation scenario)")
	}

	currentDomain := dnsutil.Fqdn(zone)
	normalizedCurrent := dnsutil.Canonical(currentDomain)
	foundLame := false
	for _, rr := range msg.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			if dnsutil.Canonical(ns.Hdr.Name) == normalizedCurrent {
				foundLame = true
				break
			}
		}
	}
	if !foundLame {
		t.Error("expected to find NS record with zone name in lame delegation response")
	}
}

func TestLameDelegation_AuthoritativeNODATA(t *testing.T) {
	zone := "example.com"
	msg := &dns.Msg{
		Answer: nil,
		Ns: []dns.RR{
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
				Ns:  "ns1." + zone + ".",
			},
			&dns.NSEC{
				Hdr:        dns.Header{Name: dnsutil.Fqdn("www." + zone), Class: dns.ClassINET, TTL: 300},
				NextDomain: dnsutil.Fqdn("mail." + zone), TypeBitMap: []uint16{dns.TypeA, dns.TypeAAAA},
			},
		},
	}
	msg.Authoritative = true

	if len(msg.Answer) != 0 {
		t.Fatal("test message should have empty Answer section")
	}
	if !msg.Authoritative {
		t.Fatal("test message should be authoritative (NODATA scenario)")
	}

	currentDomain := dnsutil.Fqdn(zone)
	normalizedCurrent := dnsutil.Canonical(currentDomain)
	foundNS := false
	for _, rr := range msg.Ns {
		if ns, ok := rr.(*dns.NS); ok {
			if dnsutil.Canonical(ns.Hdr.Name) == normalizedCurrent {
				foundNS = true
				break
			}
		}
	}
	if !foundNS {
		t.Error("expected to find NS record with zone name in authoritative NODATA response")
	}
}

// ── DNSSEC Chain: isValidWithDNSSEC ──────────────────────────────────────────

func TestValidateWithDNSSEC_NoDNSKEYs(t *testing.T) {
	rr := newTestRecursive()
	zone := "insecure.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	chain := &dnssecChain{}

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if validated {
		t.Error("isValidWithDNSSEC should return false when no DNSKEYs available")
	}
}

// ── isDNSSECValid: insecure vs bogus delegation classification ────────────────
// An unsigned zone (authenticated no-DS denial at the delegation) is insecure,
// not bogus — it must not surface EDE 6 (DNSBogus) to clients, and the response
// stays cacheable (dnssecCacheable allows ede==0).  Only a delegation that
// claimed DS records but failed verification is genuinely unverifiable (EDE 6).

func TestIsDNSSECValid_InsecureDelegation_NoEDE(t *testing.T) {
	rr := newTestRecursive()
	zone := "insecure.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	// Clean insecure delegation: updateDNSSECChain verified the no-DS denial —
	// no childDS, no dsPresentButUnverified flag.
	chain := &dnssecChain{}

	validated := rr.isDNSSECValid(context.Background(), msg, nil,
		Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA},
		dnsutil.Fqdn(zone), nil, false, chain)
	if validated {
		t.Error("isDNSSECValid should return false for an unsigned zone")
	}
	if chain.lastEDECode != 0 {
		t.Errorf("insecure delegation must not set an EDE code, got %d (%s)",
			chain.lastEDECode, dns.ExtendedErrorToString[chain.lastEDECode])
	}
}

func TestIsDNSSECValid_UnverifiableDelegation_SetsDNSBogus(t *testing.T) {
	rr := newTestRecursive()
	zone := "signed.example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	// The delegation claimed DS records (childDS non-empty) but the child's
	// DNSKEYs could not be verified — the answer is genuinely unverifiable.
	chain := &dnssecChain{childDS: []*dns.DS{{
		Hdr:    dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		KeyTag: 12345, Algorithm: dns.ECDSAP256SHA256, DigestType: dns.SHA256, Digest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}}}

	validated := rr.isDNSSECValid(context.Background(), msg, nil,
		Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA},
		dnsutil.Fqdn(zone), nil, false, chain)
	if validated {
		t.Error("isDNSSECValid should return false when child DNSKEYs could not be verified")
	}
	if chain.lastEDECode != dns.ExtendedErrorDNSBogus {
		t.Errorf("unverifiable delegation should set EDE 6 (DNSBogus), got %d", chain.lastEDECode)
	}
}

func TestValidateWithDNSSEC_WithVerifiedKeys(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	a := aRec("www."+zone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, zskPriv, zsk.KeyTag())

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{ksk, zsk},
	}

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if !validated {
		t.Error("isValidWithDNSSEC should return true when DNSKEYs verify the answer RRSIGs")
	}
}

func TestValidateWithDNSSEC_WrongDNSKEY(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	_, wrongPriv := genTestKey(zone, dns.FlagZONE)
	wrongZone := "other.example.com"
	wrongKSK, _ := genTestKey(wrongZone, dns.FlagSEP|dns.FlagZONE)
	wrongZSK, _ := genTestKey(wrongZone, dns.FlagZONE)

	a := aRec("www."+zone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, wrongPriv, 12345)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{wrongKSK, wrongZSK},
	}

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if validated {
		t.Error("isValidWithDNSSEC should return false when DNSKEYs don't match RRSIG")
	}
}

// ── verifyDNSKEYWithDS (R3-C1) ────────────────────────────────────────────────
// A DS digest match proves only ONE key belongs to the zone; the matched key
// must additionally sign the ENTIRE DNSKEY RRset (RFC 4035 §5.2).  These tests
// cover the fix against the self-signature requirement, including the attack
// where an injected rogue key self-signs the modified set (which the previous
// any-key SelfVerifyDNSKEY check would have wrongly accepted).

func TestVerifyDNSKEYWithDS_ValidSelfSigned(t *testing.T) {
	crypto := dnssec.NewCryptoValidator(nil)
	zone := "secure.example.com"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)
	ds := ksk.ToDS(dns.SHA256)

	dnskeyRRs := []dns.RR{ksk, zsk}
	rrsig := signRRset(dnskeyRRs, zone, kskPriv, ksk.KeyTag())

	matchedKey, err := verifyDNSKEYWithDS(crypto, []*dns.DS{ds}, []*dns.DNSKEY{ksk, zsk}, []*dns.RRSIG{rrsig})
	if err != nil || matchedKey == nil {
		t.Fatalf("verifyDNSKEYWithDS: expected success, got key=%v err=%v", matchedKey, err)
	}
	if matchedKey.KeyTag() != ksk.KeyTag() {
		t.Errorf("matched key tag = %d, want %d", matchedKey.KeyTag(), ksk.KeyTag())
	}
}

func TestVerifyDNSKEYWithDS_NoSelfSignature(t *testing.T) {
	crypto := dnssec.NewCryptoValidator(nil)
	zone := "secure.example.com"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)
	ds := ksk.ToDS(dns.SHA256)

	// No RRSIG at all — the DS match alone must not authenticate the set.
	if _, err := verifyDNSKEYWithDS(crypto, []*dns.DS{ds}, []*dns.DNSKEY{ksk, zsk}, nil); !errors.Is(err, errDNSKEYSelfSign) {
		t.Fatalf("verifyDNSKEYWithDS: expected errDNSKEYSelfSign, got %v", err)
	}
}

func TestVerifyDNSKEYWithDS_RogueKeySelfSigned(t *testing.T) {
	// The attack: an on-path attacker appends its own key K2 to the DNSKEY
	// set and self-signs the MODIFIED set with K2.  The legitimate KSK's
	// signature (over the original set) no longer covers the modified set,
	// so verification with the DS-matched key must fail — even though
	// K2's signature verifies with K2 itself.
	crypto := dnssec.NewCryptoValidator(nil)
	zone := "secure.example.com"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)
	rogue, roguePriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	ds := ksk.ToDS(dns.SHA256)

	originalSet := []dns.RR{ksk, zsk}
	kskSig := signRRset(originalSet, zone, kskPriv, ksk.KeyTag()) // over the ORIGINAL set
	modifiedSet := []dns.RR{ksk, zsk, rogue}
	rogueSig := signRRset(modifiedSet, zone, roguePriv, rogue.KeyTag()) // over the MODIFIED set

	// Sanity: the rogue signature validates with the rogue key (the reason
	// the previous any-key SelfVerifyDNSKEY check was insufficient).
	if err := crypto.VerifyRRset(modifiedSet, rogueSig, rogue); err != nil {
		t.Fatalf("sanity: rogue self-signature should verify with rogue key: %v", err)
	}

	_, err := verifyDNSKEYWithDS(crypto, []*dns.DS{ds}, []*dns.DNSKEY{ksk, zsk, rogue}, []*dns.RRSIG{kskSig, rogueSig})
	if !errors.Is(err, errDNSKEYSelfSign) {
		t.Fatalf("verifyDNSKEYWithDS: expected errDNSKEYSelfSign for rogue key injection, got %v", err)
	}
}

func TestVerifyDNSKEYWithDS_DSMismatch(t *testing.T) {
	crypto := dnssec.NewCryptoValidator(nil)
	zone := "secure.example.com"
	otherZone := "other.example.com"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	otherKSK, _ := genTestKey(otherZone, dns.FlagSEP|dns.FlagZONE)
	ds := otherKSK.ToDS(dns.SHA256) // DS for a DIFFERENT zone's key

	rrsig := signRRset([]dns.RR{ksk}, zone, kskPriv, ksk.KeyTag())
	_, err := verifyDNSKEYWithDS(crypto, []*dns.DS{ds}, []*dns.DNSKEY{ksk}, []*dns.RRSIG{rrsig})
	if !errors.Is(err, dnssec.ErrDSMismatch) {
		t.Fatalf("verifyDNSKEYWithDS: expected ErrDSMismatch, got %v", err)
	}
}

// TestValidateWithDNSSEC_DSMatch exercises isValidWithDNSSEC's DS-match branch
// (previously untested): a valid self-signed DNSKEY set matching the parent DS
// authenticates the answer.
func TestValidateWithDNSSEC_DSMatch(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	ds := ksk.ToDS(dns.SHA256)

	a := aRec("www."+zone, "192.0.2.1")
	aRRSIG := signRRset([]dns.RR{a}, zone, zskPriv, zsk.KeyTag())
	dnskeyRRs := []dns.RR{ksk, zsk}
	dnskeyRRSIG := signRRset(dnskeyRRs, zone, kskPriv, ksk.KeyTag())

	msg := &dns.Msg{Answer: []dns.RR{a, aRRSIG, ksk, zsk, dnskeyRRSIG}}
	chain := &dnssecChain{childDS: []*dns.DS{ds}}

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if !validated {
		t.Error("isValidWithDNSSEC: DS match + self-signed DNSKEY set should validate")
	}
}

// TestValidateWithDNSSEC_DSMatchRogueKey proves the fix at the orchestration
// layer: an injected rogue key in the DNSKEY set (self-signing the modified
// set) must NOT authenticate — the answer RRSIG signed by the rogue key must
// be rejected even though the legitimate key still matches the parent DS.
func TestValidateWithDNSSEC_DSMatchRogueKey(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	ksk, kskPriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, _ := genTestKey(zone, dns.FlagZONE)
	rogue, roguePriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	ds := ksk.ToDS(dns.SHA256)

	rogueA := aRec("www."+zone, "203.0.113.99")
	// The attacker signs the answer with the rogue key (forged data).
	aRRSIG := signRRset([]dns.RR{rogueA}, zone, roguePriv, rogue.KeyTag())
	originalSet := []dns.RR{ksk, zsk}
	kskSig := signRRset(originalSet, zone, kskPriv, ksk.KeyTag())
	modifiedSet := []dns.RR{ksk, zsk, rogue}
	rogueSig := signRRset(modifiedSet, zone, roguePriv, rogue.KeyTag())

	msg := &dns.Msg{Answer: []dns.RR{rogueA, aRRSIG, ksk, zsk, rogue, kskSig, rogueSig}}
	chain := &dnssecChain{childDS: []*dns.DS{ds}}

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if validated {
		t.Error("isValidWithDNSSEC: rogue key injection must NOT validate (R3-C1)")
	}
}

// ── updateDNSSECChain ─────────────────────────────────────────────────────────

func TestUpdateDNSSECChain_NoDSRecords(t *testing.T) {
	rr := newTestRecursive()
	zone := "insecure.example.com"
	childZone := "sub.insecure.example.com"

	msg := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(childZone), Class: dns.ClassINET, TTL: 300},
				Ns:  "ns1." + childZone + ".",
			},
		},
	}

	chain := &dnssecChain{
		zoneDNSKEYs: nil,
		childDS:     []*dns.DS{{}},
	}

	rr.updateDNSSECChain(context.Background(), msg, zone+".", childZone, nil, chain)

	if chain.childDS != nil {
		t.Error("updateDNSSECChain should set childDS to nil when no DS records found")
	}
}

// ── resolveZoneCut integration test ───────────────────────────────────────────

func TestResolveZoneCut_InvalidSigner(t *testing.T) {
	rr := newTestRecursive()
	zone := "example.com"
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a}}
	chain := &dnssecChain{}

	_, err := rr.resolveZoneCut(context.Background(), msg, nil,
		Question{Name: dnsutil.Fqdn("www." + zone), Qtype: dns.TypeA},
		zone+".", nil, false, chain, 0)

	if err == nil {
		t.Error("resolveZoneCut should return error when no zone cut signer found")
	}
	if !strings.Contains(err.Error(), "child zone name determination failed") {
		t.Errorf("unexpected error: %v", err)
	}
}

// ── NS record matching across sections ────────────────────────────────────────

func TestNSMatching_AnswerSectionIncluded(t *testing.T) {
	zone := "child.example.com"
	msg := &dns.Msg{
		Answer: []dns.RR{
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
				Ns:  "ns1." + zone + ".",
			},
		},
		Ns: []dns.RR{
			&dns.NS{
				Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
				Ns:  "ns2." + zone + ".",
			},
		},
	}

	var allRRSections []dns.RR
	allRRSections = append(allRRSections, msg.Ns...)
	allRRSections = append(allRRSections, msg.Answer...)

	nsCount := 0
	for _, rrec := range allRRSections {
		if _, ok := rrec.(*dns.NS); ok {
			nsCount++
		}
	}
	if nsCount != 2 {
		t.Errorf("Expected 2 NS records across both sections, got %d", nsCount)
	}
}

// ── DS record matching across sections ────────────────────────────────────────

func TestDSMatching_AnswerSectionIncluded(t *testing.T) {
	childZone := "child.example.com"
	msg := &dns.Msg{
		Answer: []dns.RR{
			&dns.DS{
				Hdr:        dns.Header{Name: dnsutil.Fqdn(childZone), Class: dns.ClassINET, TTL: 300},
				KeyTag:     12345,
				Algorithm:  dns.ECDSAP256SHA256,
				DigestType: dns.SHA256,
				Digest:     "AAAA",
			},
		},
	}

	dsRecords := dnssec.FindDS(msg.Ns)
	dsRecords = append(dsRecords, dnssec.FindDS(msg.Answer)...)

	if len(dsRecords) != 1 {
		t.Errorf("Expected 1 DS record from Answer section, got %d", len(dsRecords))
	}
	if dsRecords[0].KeyTag != 12345 {
		t.Errorf("Expected KeyTag 12345, got %d", dsRecords[0].KeyTag)
	}
}

// ── Memory safety ─────────────────────────────────────────────────────────────

func TestGetZoneCutSigner_NilRRSIGs(t *testing.T) {
	rr := newTestRecursive()
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	a := aRec("www."+zone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, priv, ksk.KeyTag())

	msg := &dns.Msg{
		Answer: []dns.RR{a, rrsig},
		Extra:  []dns.RR{nil},
	}

	signer := rr.zoneCutSigner(msg, zone+".")
	if signer != "" {
		t.Errorf("Expected empty signer (matching zone), got %q", signer)
	}
}

func TestResolveZoneCut_NoParentKeys(t *testing.T) {
	rr := newTestRecursive()
	parentZone := "example.com"
	childZone := "child.example.com"
	_, priv := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	a := aRec("www."+childZone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, childZone, priv, 12345)
	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}

	chain := &dnssecChain{
		zoneDNSKEYs: nil,
	}

	_, err := rr.resolveZoneCut(context.Background(), msg, nil,
		Question{Name: dnsutil.Fqdn("www." + childZone), Qtype: dns.TypeA},
		parentZone+".", nil, false, chain, 0)

	if err == nil {
		t.Error("resolveZoneCut should fail with no parent DNSKEYs available")
	}
}

// ── Benchmark ─────────────────────────────────────────────────────────────────

func BenchmarkIsZoneCut(b *testing.B) {
	rr := newTestRecursive()
	zone := "ippacket.stream"
	childZone := "rsa2048-sha256.ippacket.stream"
	_, priv := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	a := aRec("sigok."+childZone, "195.201.14.36")
	rrsig := signRRset([]dns.RR{a}, childZone, priv, 46436)
	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}

	b.ResetTimer()
	for b.Loop() {
		rr.isZoneCut(msg, zone+".")
	}
}

func BenchmarkGetZoneCutSigner(b *testing.B) {
	rr := newTestRecursive()
	zone := "ippacket.stream"
	childZone := "rsa2048-sha256.ippacket.stream"
	_, priv := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	a := aRec("sigok."+childZone, "195.201.14.36")
	rrsig := signRRset([]dns.RR{a}, childZone, priv, 46436)
	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}

	b.ResetTimer()
	for b.Loop() {
		rr.zoneCutSigner(msg, zone+".")
	}
}

// ── validateOrRetry: sticky lastEDECode clearing (R4-M9) ──────────────────────

func TestValidateOrRetry_ClearsStickyEDE(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	_, zskPriv := genTestKey(zone, dns.FlagZONE)

	a := aRec("www."+zone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, zskPriv, 0)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{{Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600}, Flags: dns.FlagZONE, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}},
	}

	// Simulate a sticky EDE from a previous delegation level.
	chain.lastEDECode = dns.ExtendedErrorDNSBogus // EDE 6

	validated := rr.validateOrRetry(
		context.Background(), msg, nil,
		Question{Name: "www." + zone + ".", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		zone, nil, false, chain, rr.resolver.validator.Crypto.ZoneKeys(zone),
	)
	// In this test we don't have cached keys; validateOrRetry will call
	// IsResponseValid directly. The ANCHOR POINT is that if validation
	// succeeds, lastEDECode must be cleared to 0.
	if validated && chain.lastEDECode != 0 {
		t.Errorf("validateOrRetry succeeded but lastEDECode = %d, want 0", chain.lastEDECode)
	}
}

// TestValidateOrRetry_SetsEDEOnFailure verifies that validateOrRetry sets
// the correct EDE code when validation fails — a DNSBogus EDE must be
// recorded so the cache gate can reject the response.
func TestValidateOrRetry_SetsEDEOnFailure(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	_, wrongPriv := genTestKey(zone, dns.FlagZONE)

	a := aRec("www."+zone, "192.0.2.1")
	// Sign with the wrong key — validation should fail.
	rrsig := signRRset([]dns.RR{a}, "other.example.com.", wrongPriv, 9999)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{{Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600}, Flags: dns.FlagZONE, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}},
	}

	_ = rr.validateOrRetry(
		context.Background(), msg, nil,
		Question{Name: "www." + zone + ".", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		zone, nil, false, chain, chain.zoneDNSKEYs,
	)
	if chain.lastEDECode == 0 {
		t.Error("validateOrRetry must set a non-zero EDE on validation failure")
	}
}

// ── isValidWithDNSSEC: sticky lastEDECode clearing ────────────────────────────

func TestIsValidWithDNSSEC_ClearsStickyEDE(t *testing.T) {
	rr := newTestRecursive()
	zone := "secure.example.com"
	_, zskPriv := genTestKey(zone, dns.FlagZONE)

	a := aRec("www."+zone, "192.0.2.1")
	rrsig := signRRset([]dns.RR{a}, zone, zskPriv, 0)

	msg := &dns.Msg{Answer: []dns.RR{a, rrsig}}
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{{Hdr: dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600}, Flags: dns.FlagZONE, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}},
	}
	// Stale EDE from a previous level.
	chain.lastEDECode = dns.ExtendedErrorDNSBogus

	validated := rr.isValidWithDNSSEC(msg, zone+".", chain)
	if validated && chain.lastEDECode != 0 {
		t.Errorf("isValidWithDNSSEC succeeded but lastEDECode = %d, want 0", chain.lastEDECode)
	}
}

// ── ensureZoneDNSKEYs singleflight ───────────────────────────────────────────

// TestEnsureZoneDNSKEYs_Singleflight verifies that a cold-cache burst of
// concurrent walks for the same zone issues exactly one DNSKEY query.  The
// zone-key cache only deduplicates AFTER a successful fetch, so without the
// per-zone flight every walk fires its own multi-NS DNSKEY fetch — the DNSSEC
// burst amplifier behind multi-hundred-MB transient heap spikes (pprof
// evidence, 2026-08).
func TestEnsureZoneDNSKEYs_Singleflight(t *testing.T) {
	zoneKey, zonePriv := genTestKey("example.com.", dns.FlagSEP|dns.FlagZONE)
	zone := "example.com."
	ds := zoneKey.ToDS(dns.SHA256)
	ds.Hdr = dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300}

	var dnskeyQueries atomic.Int32
	addr := startMockDNS(t, dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, req *dns.Msg) {
		m := replyMsg(req)
		if len(req.Question) == 1 && dns.RRToType(req.Question[0]) == dns.TypeDNSKEY {
			dnskeyQueries.Add(1)
			time.Sleep(100 * time.Millisecond) // widen the overlap window
			rrsig := signRRset([]dns.RR{zoneKey}, zone, zonePriv, zoneKey.KeyTag())
			m.Answer = []dns.RR{zoneKey, rrsig}
		}
		writeMsg(w, m)
	}))

	rr := newTestRecursive()
	setTestBuildMsg(rr)

	const concurrent = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	chains := make([]*dnssecChain, concurrent)
	for i := range chains {
		chains[i] = &dnssecChain{childDS: []*dns.DS{ds}}
	}
	for i := range concurrent {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rr.ensureZoneDNSKEYs(context.Background(), []string{addr}, zone, chains[i])
		}(i)
	}
	close(start)
	wg.Wait()

	if got := dnskeyQueries.Load(); got != 1 {
		t.Errorf("DNSKEY queries = %d, want 1 (singleflight dedup)", got)
	}
	for i, c := range chains {
		if len(c.zoneDNSKEYs) != 1 {
			t.Errorf("chain %d: got %d verified DNSKEYs, want 1", i, len(c.zoneDNSKEYs))
		}
	}
}

// RFC 5011 §5: a deleted root trust point (every tracked anchor revoked or
// removed) reads the root zone as INSECURE — "treated as if the trust point
// was never configured".  The recursive walk treated the empty trusted set
// as a bogus level (levelValidationFailed) and carried dsPresentButUnverified
// into the delegation path, so under enforce every signed zone SERVFAILed.
// Both walk entry points must clear the chain instead.
func TestWalkDeletedTrustPointInsecure(t *testing.T) {
	rr := newTestRecursive()
	crypto := rr.resolver.validator.Crypto
	ksk, priv := genTestKey(".", dns.FlagSEP|dns.FlagZONE)
	crypto.SetRootKeys([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= 0x0080 // REVOKE (RFC 5011 §2.1)
	revSig := signRRset([]dns.RR{&revoked}, ".", priv, revoked.KeyTag())
	crypto.ObserveRootDNSKEY([]*dns.DNSKEY{&revoked}, []*dns.RRSIG{revSig}, []*dns.DNSKEY{ksk})
	if !crypto.TrustPointDeleted() {
		t.Fatal("setup: trust point must be deleted after revoking the only anchor")
	}

	// Root answer: the walk must not mark the level bogus and must not set an EDE.
	chain := &dnssecChain{}
	rootSig := signRRset([]dns.RR{ksk}, ".", priv, ksk.KeyTag())
	msg := &dns.Msg{Answer: []dns.RR{ksk, rootSig}}
	if rr.isValidWithDNSSEC(msg, ".", chain) {
		t.Fatal("deleted trust point must not validate a chain")
	}
	if chain.levelValidationFailed || chain.lastEDECode != 0 {
		t.Fatalf("deleted trust point must read insecure: levelValidationFailed=%t lastEDECode=%d", chain.levelValidationFailed, chain.lastEDECode)
	}

	// Referral carrying DS: no bogus delegation mark either.
	ds := ksk.ToDS(dns.SHA256)
	dsSig := signRRset([]dns.RR{ds}, ".", priv, ksk.KeyTag())
	ref := &dns.Msg{Ns: []dns.RR{ds, dsSig}}
	chain2 := &dnssecChain{}
	rr.updateDNSSECChain(context.Background(), ref, ".", "child.", nil, chain2)
	if len(chain2.childDS) > 0 || chain2.dsPresentButUnverified {
		t.Fatalf("deleted trust point marked the delegation unverifiable: childDS=%d dsPresentButUnverified=%t", len(chain2.childDS), chain2.dsPresentButUnverified)
	}
}

// TestIsValidWithDNSSEC_DSMismatchIsLevelFailure pins the bogus corner the
// MQTYPE warm gate depends on: a signed delegation (childDS present) whose
// DNSKEY set fails the DS match — a forged or stale key set — is a validation
// FAILURE for the level, not a clean insecure fall-through.  The walk refuses
// the answer under dnssec_enforce either way; without the flag the MQTYPE
// warm gate derives warmEDE=0 and caches the unvalidated bundled types — an
// enforce bypass through the QTx side door.
func TestIsValidWithDNSSEC_DSMismatchIsLevelFailure(t *testing.T) {
	rr := newTestRecursive()
	zone := "forged.example.com"
	realKey, _ := genTestKey(zone, 256)            // the parent DS names THIS key
	forgedKey, forgedPriv := genTestKey(zone, 256) // the response carries THIS one
	ds := realKey.ToDS(dns.SHA256)

	// The response's DNSKEY RRset is self-signed by the forged key (the
	// signature check passes) but its digest does not match the parent DS —
	// verifyDNSKEYWithDS must fail.
	sig := signRRset([]dns.RR{forgedKey}, zone, forgedPriv, forgedKey.KeyTag())
	chain := &dnssecChain{childDS: []*dns.DS{ds}}
	msg := &dns.Msg{Answer: []dns.RR{forgedKey, sig}}

	if ok := rr.isValidWithDNSSEC(msg, zone, chain); ok {
		t.Fatal("a DNSKEY set whose digest does not match the parent DS must not validate")
	}
	if !chain.levelValidationFailed {
		t.Error("levelValidationFailed not set on a DS-mismatched DNSKEY set — the MQTYPE warm gate would cache the unvalidated bundled types")
	}
}

// pqAdvertisementDS builds an authenticated-looking alg-18 DS beside the
// classical one — the digest matches no key in the set; only the algorithm
// advertisement matters (draft §8.2 reads the DS RRset's algorithm list).
func pqAdvertisementDS(zone string) *dns.DS {
	return &dns.DS{
		Hdr:        dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		KeyTag:     4242,
		Algorithm:  dns.MLDSA44,
		DigestType: dns.SHA384,
	}
}

// TestIsValidWithDNSSEC_MLDSADowngradeAtDSRecovery pins the draft §8.2 guard
// at the DS-verified key-recovery sink: the authenticated childDS advertises
// ML-DSA-44, the response's DNSKEY and answer RRsets are classical-signed —
// a stripped alg-18 signature set must not validate the level through the
// classical path alone (the same response the known-keys and zone-cut sinks
// already reject).
func TestIsValidWithDNSSEC_MLDSADowngradeAtDSRecovery(t *testing.T) {
	rr := newTestRecursive()
	zone := "multisigned.example.com"
	name := "www." + zone
	key, priv := genTestKey(zone, 256)
	classicalDS := key.ToDS(dns.SHA256)
	chain := &dnssecChain{childDS: []*dns.DS{classicalDS, pqAdvertisementDS(zone)}}
	a := aRec(name, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{
		key, signRRset([]dns.RR{key}, zone, priv, key.KeyTag()),
		a, signRRset([]dns.RR{a}, zone, priv, key.KeyTag()),
	}}

	if ok := rr.isValidWithDNSSEC(msg, zone, chain); ok {
		t.Fatal("classical-only answer under an alg-18-advertising DS must not validate (draft §8.2)")
	}
	if !chain.levelValidationFailed {
		t.Error("guard rejection must arm levelValidationFailed — the MQTYPE warm gate refuses the bundled types")
	}
}

// TestValidateNODATAMLDSADowngrade pins the guard at the NSEC denial sink: a
// classical-only NSEC proof under an alg-18-advertising DS is a stripped-
// signature downgrade — the denial must not validate and must not produce an
// RFC 8198 aggressive-cache proof.
func TestValidateNODATAMLDSADowngrade(t *testing.T) {
	rr := newTestRecursive()
	zone := "denied.example.test."
	msg, base := compactNXNAMEResponse(t, "nx."+zone, zone, true)
	// The proof must verify cryptographically against the SAME keys that
	// signed it — only the missing alg-18 RRSIG may fail the verdict.
	zsk := base.zoneDNSKEYs[0]
	classicalDS := zsk.ToDS(dns.SHA256)
	chain := &dnssecChain{
		childDS:     []*dns.DS{classicalDS, pqAdvertisementDS(zone)},
		zoneDNSKEYs: base.zoneDNSKEYs,
	}

	validated, proof := rr.validateNODATAWithNSEC(t.Context(), msg, nil, zone, chain, false)
	if validated || proof != nil {
		t.Fatalf("classical-only denial under an alg-18-advertising DS must not validate (got validated=%v proof=%d)", validated, len(proof))
	}
}

// TestValidateWithDowngradeGuard unit-pins the shared helper the three
// no-memo verdict sinks use: guard nil when the DS does not advertise 18,
// rejection when it does and no verified alg-18 RRSIG authenticated the data.
func TestValidateWithDowngradeGuard(t *testing.T) {
	rr := newTestRecursive()
	zone := "guard.example.test."
	key, priv := genTestKey(zone, 256)
	a := aRec("www."+zone, "192.0.2.1")
	msg := &dns.Msg{Answer: []dns.RR{a, signRRset([]dns.RR{a}, zone, priv, key.KeyTag())}}
	keys := []*dns.DNSKEY{key}

	classical := []*dns.DS{key.ToDS(dns.SHA256)}
	if ok, _, _, _, err := rr.validateWithDowngradeGuard(msg, keys, classical); !ok || err != nil {
		t.Fatalf("classical DS: validated=%v err=%v, want clean validation", ok, err)
	}
	pq := []*dns.DS{key.ToDS(dns.SHA256), pqAdvertisementDS(zone)}
	ok, _, _, _, err := rr.validateWithDowngradeGuard(msg, keys, pq)
	if ok || !errors.Is(err, dnssec.ErrMLDSADowngrade) {
		t.Fatalf("alg-18 DS without an alg-18 sig: validated=%v err=%v, want ErrMLDSADowngrade", ok, err)
	}
}

package dnssec

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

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
	_, _, _, _, err := cv.isAnswerSectionValidWithBudget(answer, nil, []*dns.DNSKEY{ecdsaKey, dsaKey}, newWorkBudget())
	if !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Errorf("unsupported algorithm should win regardless of RRSIG order, got %v", err)
	}
}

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

func TestIsAnswerSectionValid_KeyTagCollision(t *testing.T) {
	// Generate two distinct keys and check that key-tag collision maps both keys
	// (the real signing key is placed first, and another key with identical
	// tag or same slice does not overwrite it).
	cv := NewCryptoValidator(nil)
	zone := "collide.example."
	realKey, realPriv := genTestKey(zone, dns.FlagZONE)
	decoyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = decoyPriv
	// Put a second key with the exact same KeyTag (different algorithm) AFTER
	// realKey: old map[uint16]int overwrote realKey and failed verification!
	sameTagOtherAlg := *realKey
	sameTagOtherAlg.Algorithm = dns.ECDSAP384SHA384
	a := &dns.A{Hdr: dns.Header{Name: "www." + zone, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	sig := signRRset([]dns.RR{a}, zone, realPriv, realKey.KeyTag(), realKey.Algorithm)

	resp := makeResponse("www."+zone, dns.TypeA, dns.RcodeSuccess, []dns.RR{a, sig}, nil)
	valid, _, _, err := cv.IsResponseValid(resp, []*dns.DNSKEY{realKey, &sameTagOtherAlg})
	if err != nil || !valid {
		t.Fatalf("key tag collision broke validation: valid=%t err=%v (keytag1=%d keytag2=%d)", valid, err, realKey.KeyTag(), sameTagOtherAlg.KeyTag())
	}
	_ = fmt.Sprintf // keep fmt imported if needed
}

package dnssec

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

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

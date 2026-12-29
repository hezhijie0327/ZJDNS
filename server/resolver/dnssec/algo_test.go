package dnssec

import (
	"crypto/mldsa"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestSupportedAlgorithms pins the RFC 6975 lists to the predicates that
// decide what the validator accepts: every algorithm number is listed
// exactly when its predicate holds, and the concrete sets are spelled out so
// a change to either side shows up as a diff.
func TestSupportedAlgorithms(t *testing.T) {
	for alg := range 256 {
		number := uint8(alg)
		if got := slices.Contains(SupportedAlgorithms.DAU, number); got != isVerifiedAlgorithm(number) {
			t.Errorf("DAU lists algorithm %d = %t, the verifier accepts it = %t", number, got, isVerifiedAlgorithm(number))
		}
		if got := slices.Contains(SupportedAlgorithms.DHU, number); got != isSupportedDSDigest(number) {
			t.Errorf("DHU lists digest %d = %t, the validator accepts it = %t", number, got, isSupportedDSDigest(number))
		}
		if got := slices.Contains(SupportedAlgorithms.N3U, number); got != isSupportedNSEC3Hash(number) {
			t.Errorf("N3U lists hash %d = %t, the validator accepts it = %t", number, got, isSupportedNSEC3Hash(number))
		}
	}

	want := struct{ dau, dhu, n3u []byte }{
		// RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512, ECDSAP256SHA256,
		// ECDSAP384SHA384, ED25519, ED448, SM2SM3, ML-DSA-44, ML-DSA-MTL,
		// ECC-GOST12.
		dau: []byte{5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 19, 23},
		// SHA-1, SHA-256, GOST R 34.11-2012, SHA-384, SM3.
		dhu: []byte{1, 2, 4, 5, 6},
		n3u: []byte{dns.SHA1},
	}
	if !bytesEqual(SupportedAlgorithms.DAU, want.dau) || !bytesEqual(SupportedAlgorithms.DHU, want.dhu) || !bytesEqual(SupportedAlgorithms.N3U, want.n3u) {
		t.Errorf("supported algorithms = %v / %v / %v, want %v / %v / %v",
			SupportedAlgorithms.DAU, SupportedAlgorithms.DHU, SupportedAlgorithms.N3U, want.dau, want.dhu, want.n3u)
	}
}

func bytesEqual(a, b []byte) bool {
	return slices.Equal(a, b)
}

// TestIsSupportedDS_SHA1Algorithm pins the RFC 9905 §2 role split: a DS
// record naming an RSASHA1-family key (algorithms 5/7) is never a trust
// link, while those algorithms stay verifiable for RRSIGs and a
// supported-algorithm DS with the same digest is accepted.
func TestIsSupportedDS_SHA1Algorithm(t *testing.T) {
	for _, alg := range []uint8{dns.RSASHA1, dns.RSASHA1NSEC3SHA1} {
		if isSupportedDS(&dns.DS{Algorithm: alg, DigestType: dns.SHA256}) {
			t.Errorf("DS with algorithm %d accepted; RFC 9905 §2 requires insecure treatment", alg)
		}
		if !isVerifiedAlgorithm(alg) {
			t.Errorf("algorithm %d not verifiable; RFC 9905 §2 keeps RRSIG validation mandatory", alg)
		}
	}
	if !isSupportedDS(&dns.DS{Algorithm: dns.RSASHA256, DigestType: dns.SHA256}) {
		t.Error("DS with algorithm 8 (RSASHA256, digest SHA-256) rejected")
	}
	if isSupportedDS(&dns.DS{Algorithm: dns.RSASHA256, DigestType: 9}) {
		t.Error("DS with unsupported digest type 9 accepted")
	}
	if isSupportedDS(nil) {
		t.Error("nil DS accepted")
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
	if _, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{dnskey}); err != nil {
		t.Errorf("MLDSA44 DS chain should verify: %v", err)
	}
}

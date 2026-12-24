package dnssec

import (
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestDenialOfExistence_MissingNSEC(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)

	// NODATA response with no NSEC/NSEC3 proof at all.
	resp := &dns.Msg{}
	dnsutil.SetQuestion(resp, dnsutil.Fqdn("www."+zone), dns.TypeA)
	resp.Response = true
	resp.Rcode = dns.RcodeSuccess

	_, _, _, err := cv.isDenialOfExistenceValidNODATA(resp, "www.example.com.", dns.TypeA, []*dns.DNSKEY{ksk})
	if !errors.Is(err, ErrMissingNSEC) {
		t.Errorf("missing NSEC proof should map to ErrMissingNSEC, got %v", err)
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

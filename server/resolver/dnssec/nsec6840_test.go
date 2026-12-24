package dnssec

// RFC 6840 §4.1 nonexistence-proof restrictions and the RFC 4035 §5.4
// wildcard-NODATA coverage requirement, exercised at the match-level helpers
// (no signatures needed — crypto verification happens before these run).

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

// nsecRec builds an NSEC with the given owner/next and type bitmap.
func nsecRec(owner, next string, bitmap ...uint16) *dns.NSEC {
	return &dns.NSEC{
		Hdr:        dns.Header{Name: owner, Class: dns.ClassINET, TTL: 300},
		NextDomain: next,
		TypeBitMap: bitmap,
	}
}

// ── RFC 6840 §4.1: delegation-name NSEC proves NODATA only for DS ────────────

// TestMatchesNSECDenial_DelegationNameDSOnly pins audit item #2: an NSEC
// matching the qname with the delegation bitmap (NS set, SOA clear) must not
// serve as an exact-match NODATA proof for any qtype except DS (RFC 6840
// §4.1: all RRs at that owner name other than DS belong to the child zone).
func TestMatchesNSECDenial_DelegationNameDSOnly(t *testing.T) {
	// A signed delegation: the parent's NSEC at the cut shows NS (the
	// delegation exists) and nothing else child-side.
	deleg := nsecRec("deleg.example.com.", "z.example.com.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)

	if !matchesNSECDenial(deleg, "deleg.example.com.", dns.TypeDS, "NODATA") {
		t.Error("delegation NSEC without DS bit must prove no-DS (RFC 4035 §5.2)")
	}
	if matchesNSECDenial(deleg, "deleg.example.com.", dns.TypeA, "NODATA") {
		t.Error("delegation NSEC must not prove A NODATA at the delegation name (RFC 6840 §4.1)")
	}
	if matchesNSECDenial(deleg, "deleg.example.com.", dns.TypeMX, "NODATA") {
		t.Error("delegation NSEC must not prove MX NODATA at the delegation name")
	}

	// Control: an apex NSEC (NS + SOA) is an ordinary name — A NODATA works.
	apex := nsecRec("example.com.", "deleg.example.com.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	if !matchesNSECDenial(apex, "example.com.", dns.TypeA, "NODATA") {
		t.Error("NS+SOA bitmap is an ordinary name: A NODATA should hold")
	}
	// Control: DS NODATA at an ordinary name still fails on a present DS bit.
	dsPresent := nsecRec("signed.example.com.", "z.example.com.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC)
	if matchesNSECDenial(dsPresent, "signed.example.com.", dns.TypeDS, "NODATA") {
		t.Error("DS bit set: no-DS proof must not hold")
	}
}

// ── RFC 6840 §4.1: DNAME-bit NSEC proves nothing below its owner ─────────────

// TestNSECProvesNXDOMAIN_DNAMEBitmap pins audit item #3: an NSEC whose owner
// carries the DNAME bit must not prove the nonexistence of subdomains of that
// owner (RFC 6840 §4.1) — a DNAME occludes the subdomain space (RFC 6672
// §2.4), so an NXDOMAIN "proof" covering names below it is bogus.
func TestNSECProvesNXDOMAIN_DNAMEBitmap(t *testing.T) {
	// The covering NSEC's owner is example.com. (a DNAME holder) and the
	// interval also spans *.example.com. — one record would carry the whole
	// §5.4 proof were it not for the DNAME bit.
	withDNAME := nsecRec("example.com.", "zexample.example.com.", dns.TypeDNAME, dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	if nsecProvesNXDOMAIN([]*dns.NSEC{withDNAME}, "sub.example.com.") {
		t.Error("DNAME-bit NSEC must not prove subdomain NXDOMAIN (RFC 6840 §4.1)")
	}
	// Control: the identical record without the DNAME bit proves it.
	withoutDNAME := nsecRec("example.com.", "zexample.example.com.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	if !nsecProvesNXDOMAIN([]*dns.NSEC{withoutDNAME}, "sub.example.com.") {
		t.Error("identical NSEC without the DNAME bit should prove the NXDOMAIN")
	}
}

// TestMatchesNSECDenial_WildcardDNAME pins the wildcard branch of the DNAME
// rule: an NSEC at "*.example.com." with the DNAME bit cannot serve as the
// wildcard NODATA record for names below the star's parent.
func TestMatchesNSECDenial_WildcardDNAME(t *testing.T) {
	wildDNAME := nsecRec("*.example.com.", "z.example.com.", dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
	if matchesNSECDenial(wildDNAME, "sub.example.com.", dns.TypeA, "NODATA") {
		t.Error("wildcard DNAME-bit NSEC must not prove subdomain NODATA (RFC 6840 §4.1)")
	}
	wild := nsecRec("*.example.com.", "z.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if !matchesNSECDenial(wild, "sub.example.com.", dns.TypeA, "NODATA") {
		t.Error("wildcard NSEC without DNAME bit should prove wildcard NODATA")
	}
}

// TestMatchesNSECDenial_DNAMEOwnerExactNODATA pins the legitimate use the
// restriction must not break: a DNAME-bit NSEC at the qname itself still
// proves NODATA for other types at that name (RFC 6672 §5.3.2 — the DNAME
// bit only asserts the DNAME RRset exists).
func TestMatchesNSECDenial_DNAMEOwnerExactNODATA(t *testing.T) {
	dnameOwner := nsecRec("www.example.com.", "z.example.com.", dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
	if !matchesNSECDenial(dnameOwner, "www.example.com.", dns.TypeA, "NODATA") {
		t.Error("DNAME-bit NSEC at the qname itself should prove A NODATA (RFC 6672 §5.3.2)")
	}
}

// TestHasNSECCovering_DNAMEOwner pins the covering-set half of the DNAME
// rule: an NSEC whose owner holds the DNAME bit does not count as the
// covering proof for a name below that owner.
func TestHasNSECCovering_DNAMEOwner(t *testing.T) {
	dnameCover := nsecRec("example.com.", "zexample.example.com.", dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
	if hasNSECCovering([]*dns.NSEC{dnameCover}, "sub.example.com.", nil) {
		t.Error("DNAME-bit owner must not cover subdomain nonexistence")
	}
	plainCover := nsecRec("aaaa.example.com.", "zzzz.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if !hasNSECCovering([]*dns.NSEC{plainCover}, "sub.example.com.", nil) {
		t.Error("ordinary covering NSEC should cover the subdomain")
	}
	// The wildcard record's own interval must never double as the covering
	// proof — a replayed duplicate of the same interval counts either.
	wildcard := nsecRec("*.example.com.", "z.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if hasNSECCovering([]*dns.NSEC{wildcard}, "sub.example.com.", wildcard) {
		t.Error("the wildcard record must not serve as its own qname-coverage proof")
	}
	dup := nsecRec("*.example.com.", "z.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if hasNSECCovering([]*dns.NSEC{wildcard, dup}, "sub.example.com.", wildcard) {
		t.Error("a replayed duplicate of the wildcard interval is not a covering proof")
	}
}

// ── RFC 4035 §5.4: wildcard NODATA needs the qname-coverage proof ────────────

// TestNSECProvesNODATA_WildcardRequiresQnameCoverage pins audit item #7: the
// wildcard-expanded NODATA proof requires BOTH the "*.ancestor" record
// lacking QTYPE/CNAME AND an NSEC covering the literal qname (RFC 4035 §5.4 —
// both parts of the proof must be validated).
func TestNSECProvesNODATA_WildcardRequiresQnameCoverage(t *testing.T) {
	wildcard := nsecRec("*.example.com.", "z.example.com.", dns.TypeRRSIG, dns.TypeNSEC)

	// Wildcard record alone — no covering NSEC for the qname: a replay from
	// a zone that HAS sub.example.com. would otherwise validate.
	if nsecProvesNODATA([]*dns.NSEC{wildcard}, "sub.example.com.", dns.TypeA) {
		t.Error("wildcard NSEC without qname coverage must not prove NODATA (RFC 4035 §5.4)")
	}

	cover := nsecRec("aaaa.example.com.", "zzzz.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if !nsecProvesNODATA([]*dns.NSEC{wildcard, cover}, "sub.example.com.", dns.TypeA) {
		t.Error("wildcard record + covering NSEC should prove wildcard NODATA")
	}

	// The covering NSEC must actually cover the qname — an unrelated
	// interval does not satisfy §5.4.
	unrelated := nsecRec("aaaa.example.org.", "zzzz.example.org.", dns.TypeRRSIG, dns.TypeNSEC)
	if nsecProvesNODATA([]*dns.NSEC{wildcard, unrelated}, "sub.example.com.", dns.TypeA) {
		t.Error("coverage from another zone's interval must not satisfy §5.4")
	}

	// Exact-match NODATA needs no coverage — the existing single-record form
	// keeps working.
	exact := nsecRec("sub.example.com.", "z.example.com.", dns.TypeRRSIG, dns.TypeNSEC)
	if !nsecProvesNODATA([]*dns.NSEC{exact}, "sub.example.com.", dns.TypeA) {
		t.Error("exact-match NODATA should not require wildcard coverage")
	}
}

// ── RFC 6840 §4.1: DNAME-bit NSEC3 closest-encloser proofs ──────────────────

// TestFindClosestEncloser_DNAMEMatchRejected pins the NSEC3 half of audit
// item #3: when the closest-encloser match carries the DNAME bit, the proof
// would assert nonexistence of names below a redirecting owner — rejected.
func TestFindClosestEncloser_DNAMEMatchRejected(t *testing.T) {
	zone := "example.com."
	ceName := "g.example.com."
	qname := "a.g.example.com."

	hCE := nsec3HashName(ceName, dns.SHA1, 0, "")

	// Universal cover: (000...0, VVV...V) covers every real hash.
	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	universalCover := &dns.NSEC3{
		Hdr:  dns.Header{Name: lowHash + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: highHash, TypeBitMap: []uint16{},
	}
	ceMatchDNAME := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE,
		TypeBitMap: []uint16{dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	if _, ok := findClosestEncloserWithBudget([]*dns.NSEC3{universalCover, ceMatchDNAME}, qname, dns.SHA1, 0, "", nil); ok {
		t.Error("DNAME-bit closest-encloser match must not prove nonexistence below it (RFC 6840 §4.1)")
	}

	// Control: the same set without the DNAME bit yields the encloser.
	ceMatchPlain := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "", NextDomain: hCE,
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	ce, ok := findClosestEncloserWithBudget([]*dns.NSEC3{universalCover, ceMatchPlain}, qname, dns.SHA1, 0, "", nil)
	if !ok || ce != ceName {
		t.Errorf("CE = %q ok=%t, want %q true (control without DNAME bit)", ce, ok, ceName)
	}
}

// TestDelegationNSECReplayDecoy pins the R1 P0 fix: the RFC 6840 §4.1
// ancestor-delegation filter must judge on cryptographically VERIFIED
// signatures only.  An on-path attacker replays the REAL child-zone apex
// NSEC RRSIG (SignerName == the delegation NSEC's owner) alongside the real
// parent-zone delegation NSEC — a raw-signature scan short-circuits on the
// decoy ("signed by its own zone"), un-filters the delegation NSEC, and the
// covering interval then "proves" NXDOMAIN for the whole sub-tree with a
// verified parent signature feeding RFC 8198 aggressive negative caching.
func TestDelegationNSECReplayDecoy(t *testing.T) {
	const parent, child = "example.com.", "a.example.com."
	parentZSK, parentPriv := genTestKey(parent, dns.FlagZONE)
	childZSK, childPriv := genTestKey(child, dns.FlagZONE)

	delegation := &dns.NSEC{
		Hdr:        dns.Header{Name: child, Class: dns.ClassINET, TTL: 300},
		NextDomain: "b.example.com.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG},
	}
	realSig := signRRset([]dns.RR{delegation}, parent, parentPriv, parentZSK.KeyTag(), dns.ECDSAP256SHA256)
	// Decoy: real child-zone apex NSEC signature replayed into the response —
	// its SignerName equals the delegation NSEC's owner and it matches the
	// FindRRSIGs(owner, NSEC) scan, but it verifies under nothing the
	// validator trusts.
	decoySig := signRRset([]dns.RR{delegation}, child, childPriv, childZSK.KeyTag(), dns.ECDSAP256SHA256)

	cv := NewCryptoValidator(testCache())

	budget := newWorkBudget()
	verified, proves := cv.verifyNSEC(
		// Authority-section order is attacker-controlled: the decoy rides
		// FIRST, ahead of the real parent-zone signature.
		[]*dns.RRSIG{decoySig, realSig},
		[]*dns.NSEC{delegation},
		[]*dns.DNSKEY{parentZSK},
		"x.a.example.com.", // strictly below the delegated child
		dns.TypeA,
		"NXDOMAIN",
		budget,
	)
	if proves {
		t.Error("delegation NSEC + replayed apex decoy must not prove sub-tree NXDOMAIN (RFC 6840 §4.1 bypass)")
	}
	if len(verified) != 0 {
		t.Errorf("delegation NSEC must be filtered from the verified set, got %d records", len(verified))
	}
}

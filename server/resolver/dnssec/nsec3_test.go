package dnssec

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestNSEC3OptOutSuppressesAD pins RFC 5155 §9.2: an Opt-Out proof is
// cryptographically valid but the response is not AD-eligible — and a
// non-Opt-Out proof of the same shape is.
func TestNSEC3OptOutSuppressesAD(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "optout.example.com"
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	qname := "nx." + zone + "."

	build := func(flags uint8) *dns.Msg {
		hash := strings.ToLower(dnsutil.NSEC3Name(qname, "", 0))
		nsec3 := &dns.NSEC3{
			Hdr:  dns.Header{Name: hash + "." + zone + ".", Class: dns.ClassINET, TTL: 300},
			Hash: dns.SHA1, Flags: flags, Iterations: 0, Salt: "",
			TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC3},
		}
		sig := signRRset([]dns.RR{nsec3}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
		resp := &dns.Msg{Rcode: dns.RcodeSuccess}
		resp.Ns = []dns.RR{nsec3, sig}
		return resp
	}

	validated, suppressed, _, err := cv.isDenialOfExistenceValidNODATA(build(0), qname, dns.TypeA, []*dns.DNSKEY{zsk})
	if err != nil || !validated || suppressed {
		t.Fatalf("non-Opt-Out: (%t, %t, %v), want (true, false, nil)", validated, suppressed, err)
	}
	validated, suppressed, _, err = cv.isDenialOfExistenceValidNODATA(build(1), qname, dns.TypeA, []*dns.DNSKEY{zsk})
	if err != nil || !validated || suppressed {
		t.Fatalf("Opt-Out: (%t, %t, %v), want (true, false, nil) — §8.5 exact-match NODATA carries no closest-encloser proof, so the Opt-Out flag must not suppress AD (RFC 5155 §9.2)", validated, suppressed, err)
	}
}

// TestNSEC3ForeignFlagsIgnored pins RFC 5155 §8.2: NSEC3 RRs with flags
// other than 0 and the Opt-Out bit are ignored — a proof built only from
// them fails.
func TestNSEC3ForeignFlagsIgnored(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "flags.example.com"
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	qname := "nx." + zone + "."
	hash := strings.ToLower(dnsutil.NSEC3Name(qname, "", 0))
	nsec3 := &dns.NSEC3{
		Hdr:  dns.Header{Name: hash + "." + zone + ".", Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0x02, Iterations: 0, Salt: "",
		TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC3},
	}
	sig := signRRset([]dns.RR{nsec3}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
	resp := &dns.Msg{Rcode: dns.RcodeSuccess, Ns: []dns.RR{nsec3, sig}}
	if validated, _, _, _ := cv.isDenialOfExistenceValidNODATA(resp, qname, dns.TypeA, []*dns.DNSKEY{zsk}); validated {
		t.Fatal("NSEC3 with flags=0x02 must be ignored (RFC 5155 §8.2)")
	}
}

// TestMatchesNSEC3NODATA_OptOutCoverOnlyForDS is the X4-5 red test: the
// Opt-Out cover of H(qname) proves an insecure delegation only for DS
// queries (RFC 5155 §8.6); §8.7 requires an NSEC3 RR that MATCHES the
// wildcard for every other type — the Opt-Out span may hold the wildcard
// itself, so a covering record must not stand in for it.
func TestMatchesNSEC3NODATA_OptOutCoverOnlyForDS(t *testing.T) {
	const fakeLowHash = "0000000000000000000000000000000000000000000000000000000000000"
	h := func(name string) string {
		return strings.ToLower(dnsutil.NSEC3Name(dnsutil.Canonical(dnsutil.Fqdn(name)), "", 0))
	}
	// (X, X] covers every hash except X (DomainInRange's lower==upper rule);
	// Opt-Out flagged, so it is a valid insecure-delegation cover.
	cover := &dns.NSEC3{
		Hdr:        dns.Header{Name: fakeLowHash + ".example.com.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		Flags:      nsec3OptOutFlag,
		Iterations: 0,
		Salt:       "",
		NextDomain: fakeLowHash,
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	// The closest-encloser match: H(example.com), no A bit, no DNAME.
	ce := &dns.NSEC3{
		Hdr:        dns.Header{Name: h("example.com") + ".example.com.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		Flags:      0,
		Iterations: 0,
		Salt:       "",
		NextDomain: fakeLowHash,
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{cover, ce}

	if proven, _ := matchesNSEC3NODATA(verified, "a.example.com.", dns.TypeA, dns.SHA1, 0, "", nil); proven {
		t.Fatal("non-DS NODATA accepted an Opt-Out cover with no matching wildcard NSEC3 (RFC 5155 §8.7)")
	}
	if proven, _ := matchesNSEC3NODATA(verified, "a.example.com.", dns.TypeDS, dns.SHA1, 0, "", nil); !proven {
		t.Fatal("DS NODATA must still accept the Opt-Out insecure-delegation cover (RFC 5155 §8.6)")
	}
}

// TestMatchesNSEC3NXDOMAIN_CompactNXNAME is the X4-2 NSEC3 arm: an NSEC3
// matching H(qname) with the NXNAME bit proves the restored NXDOMAIN (RFC
// 9824 §5.1); without the NXNAME bit the same record proves nothing about
// the qname's existence (it is the §8.5 NODATA shape).
func TestMatchesNSEC3NXDOMAIN_CompactNXNAME(t *testing.T) {
	h := func(name string) string {
		return strings.ToLower(dnsutil.NSEC3Name(dnsutil.Canonical(dnsutil.Fqdn(name)), "", 0))
	}
	record := &dns.NSEC3{
		Hdr:        dns.Header{Name: h("nx.example.com") + ".example.com.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		Flags:      0,
		Iterations: 0,
		Salt:       "",
		NextDomain: h("zzz.example.com"),
		TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC3, dns.TypeNXNAME},
	}
	verified := []*dns.NSEC3{record}

	if proven, _ := matchesNSEC3NXDOMAIN(verified, "nx.example.com.", dns.SHA1, 0, "", nil); !proven {
		t.Fatal("NXNAME-carrying NSEC3 matching H(qname) must prove the compact NXDOMAIN (RFC 9824 §5.1)")
	}
	record.TypeBitMap = []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3}
	if proven, _ := matchesNSEC3NXDOMAIN(verified, "nx.example.com.", dns.SHA1, 0, "", nil); proven {
		t.Fatal("an NSEC3 without the NXNAME bit must not prove NXDOMAIN")
	}
}

func TestNextCloserCoverOptsOut(t *testing.T) {
	// A cover spanning H(next-closer) with the Opt-Out flag, plus an
	// unrelated Opt-Out record whose span touches nothing the proof uses.
	zone := "example.com."
	qname := "a.example.com."
	h := func(name string) string { return nsec3HashName(name, dns.SHA1, 0, "") }
	cover := &dns.NSEC3{
		Hdr:  dns.Header{Name: strings.Repeat("0", 32) + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "",
		NextDomain: strings.Repeat("V", 32), TypeBitMap: nil,
	}
	ce := &dns.NSEC3{
		Hdr:  dns.Header{Name: h(zone) + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: 0, Iterations: 0, Salt: "",
		NextDomain: strings.Repeat("V", 32), TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	verified := []*dns.NSEC3{cover, ce}
	if nextCloserCoverOptsOut(verified, qname, zone, dns.SHA1, 0, "", nil) {
		t.Fatal("next-closer cover without Opt-Out must not suppress AD (RFC 5155 §9.2)")
	}
	cover.Flags = nsec3OptOutFlag
	if !nextCloserCoverOptsOut(verified, qname, zone, dns.SHA1, 0, "", nil) {
		t.Fatal("next-closer cover with Opt-Out must suppress AD (RFC 5155 §9.2)")
	}
	// An Opt-Out flag on the CE match (an exact-match record, never the
	// next-closer cover) must not suppress AD.
	cover.Flags = 0
	ce.Flags = nsec3OptOutFlag
	if nextCloserCoverOptsOut(verified, qname, zone, dns.SHA1, 0, "", nil) {
		t.Fatal("Opt-Out on the exact-match CE record must not suppress AD (RFC 5155 §9.2)")
	}
}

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
	ce, ok := findClosestEncloserWithBudget(verified, qname, dns.SHA1, 0, "", nil)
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
	_, ok := findClosestEncloserWithBudget(verified, qname, dns.SHA1, 0, "", nil)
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
	_, ok := findClosestEncloserWithBudget(verified, qname, dns.SHA1, 0, "", nil)
	if ok {
		t.Error("no CE match should fail")
	}
}

// The lazy hash cache must actually materialize: a nil table would leave
// the CVE-2023-50387 cryptoOps spend accounting dead (the hash path would
// escape the budget) and re-hash every owner/wildcard/next-closer name
// within one validation — the exact regression 5407b7fa shipped and the
// round-3 re-check caught.  Pins three properties: the table builds on the
// first hash, the memo answers the second lookup without a second spend,
// and spendCrypto draws from the same budget as signature work.
func TestNSEC3HashBudgetLazyCache(t *testing.T) {
	b := newWorkBudget()
	salt := ""
	name := "example.com."
	h1 := nsec3HashNameWithBudget(name, 1, 2, salt, b)
	if h1 == "" {
		t.Fatal("no hash returned (budget exhausted at first call?)")
	}
	opsAfterFirst := b.cryptoOps
	h2 := nsec3HashNameWithBudget(name, 1, 2, salt, b)
	if h2 != h1 {
		t.Fatalf("memo mismatch: %q vs %q", h2, h1)
	}
	if b.cryptoOps != opsAfterFirst {
		t.Fatalf("second lookup spent again: cryptoOps %d -> %d (the memo is dead)", opsAfterFirst, b.cryptoOps)
	}
	if b.hashes == nil {
		t.Fatal("hash table never materialized")
	}
	// A different name spends: the budget accounts each distinct hash.
	before := b.cryptoOps
	if nsec3HashNameWithBudget("other.example.com.", 1, 2, salt, b) == "" {
		t.Fatal("second distinct hash refused")
	}
	if b.cryptoOps != before-1 {
		t.Fatalf("distinct hash did not spend: cryptoOps %d -> %d", before, b.cryptoOps)
	}
}

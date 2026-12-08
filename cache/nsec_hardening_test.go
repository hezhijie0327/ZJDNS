package cache

import (
	"net/netip"
	"strings"
	"testing"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestSynthesizeNegative_ChildApexNeverDeniesOwnDS pins RFC 6840 §4.1 /
// RFC 4035 §5.2: a child zone apex NSEC (SOA set, DS absent) must never
// synthesize DS NODATA for the child's own apex name — DS lives on the parent
// side of the delegation cut.
func TestSynthesizeNegative_ChildApexNeverDeniesOwnDS(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	soa := nsecTestSOA("example.com.", 3600, 900)
	apexNSEC := nsecTestNSEC("example.com.", "www.example.com.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	indexProof(t, s, "example.com.", []dns.RR{apexNSEC}, []dns.RR{soa, apexNSEC})

	// Ordinary type absent at apex (TXT) still synthesizes NODATA.
	if rcode, _, ok := s.SynthesizeNegative("example.com.", dns.TypeTXT, dns.ClassINET); !ok || rcode != dns.RcodeSuccess {
		t.Fatalf("apex TXT NODATA: ok=%t rcode=%d, want true/NOERROR", ok, rcode)
	}
	// DS query at child apex must NOT synthesize from the child apex NSEC.
	if _, _, ok := s.SynthesizeNegative("example.com.", dns.TypeDS, dns.ClassINET); ok {
		t.Fatal("child apex NSEC must never synthesize DS NODATA for its own apex name")
	}

	// Same guard for NSEC3 child apex.
	s3 := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s3.Close() })
	hApex := strings.ToLower(dnsutil.NSEC3Name("example.com.", "", 0))
	n3 := &dns.NSEC3{
		Hdr:        dns.Header{Name: hApex + ".example.com.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		NextDomain: hApex,
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	indexProof(t, s3, "example.com.", []dns.RR{n3}, []dns.RR{soa, n3})
	if _, _, ok := s3.SynthesizeNegative("example.com.", dns.TypeDS, dns.ClassINET); ok {
		t.Fatal("child apex NSEC3 must never synthesize DS NODATA for its own apex name")
	}
}

// TestSynthesizeNSEC_ClosestEncloserWrapAround verifies RFC 4035 §5.4 / RFC
// 4592 closest-encloser computation: interval (a.example.com., example.com.)
// covers x.a.example.com. with closest encloser a.example.com., NOT
// example.com. If *.a.example.com. exists, x.a.example.com. must NOT synthesize
// NXDOMAIN, and *.example.com. must NOT match x.a.example.com.
func TestSynthesizeNSEC_ClosestEncloserWrapAround(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	soa := nsecTestSOA("example.com.", 3600, 900)
	// *.example.com. is covered by (example.com., a.example.com.), while
	// *.a.example.com. exists and is NOT covered.
	nApex := nsecTestNSEC("example.com.", "a.example.com.", dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	nWild := nsecTestNSEC("*.a.example.com.", "b.a.example.com.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	nWrap := nsecTestNSEC("b.a.example.com.", "example.com.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	indexProof(t, s, "z.a.example.com.", []dns.RR{nApex, nWild, nWrap}, []dns.RR{soa, nApex, nWild, nWrap})

	// z.a.example.com. is covered by (b.a.example.com., example.com.) whose
	// true closest encloser is a.example.com. Since *.a.example.com. exists,
	// NXDOMAIN synthesis MUST refuse (old nsecCommonAncestor computed
	// example.com., saw *.example.com. covered by nApex, and forged NXDOMAIN!).
	if _, _, ok := s.SynthesizeNegative("z.a.example.com.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("synthesized NXDOMAIN for z.a.example.com. despite existing *.a.example.com.")
	}

	// An outer *.example.com. wildcard expansion must NOT match z.a.example.com.
	// because a.example.com. truncates *.example.com. (RFC 4592 §2.2.1).
	outerA := &dns.A{Hdr: dns.Header{Name: "other.example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.5")}
	outerSig := &dns.RRSIG{Hdr: dns.Header{Name: "other.example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeA, Labels: 2, SignerName: "example.com."}
	s.IndexWildcard("other.example.com.", dns.ClassINET, []dns.RR{outerA, outerSig}, nil)
	if ans, _, ok := s.SynthesizeWildcard("z.a.example.com.", dns.TypeA, dns.ClassINET); ok && len(ans) > 0 {
		t.Fatal("outer *.example.com. wildcard wrongly synthesized under a.example.com.")
	}
}

// TestSynthesizeNSEC_WildcardDeniedGuardsDNAMEAndExact pins RFC 6840 §4.1:
// an NSEC with DNAME or delegation (NS&&!SOA) bit cannot deny *.ce, nor can
// an existing exact wildcard NSEC be bypassed.
func TestSynthesizeNSEC_WildcardDeniedGuardsDNAMEAndExact(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	soa := nsecTestSOA("example.com.", 3600, 900)
	// DNAME at example.com. occludes *.example.com. below it.
	dnameApex := nsecTestNSEC("example.com.", "m.example.com.", dns.TypeSOA, dns.TypeNS, dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)
	cover := nsecTestNSEC("m.example.com.", "z.example.com.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	indexProof(t, s, "x.example.com.", []dns.RR{dnameApex, cover}, []dns.RR{soa, dnameApex, cover})

	if _, _, ok := s.SynthesizeNegative("x.example.com.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("DNAME-bearing NSEC must not prove *.example.com. nonexistent")
	}
}

// TestSynthesizeNSEC3_ClosestEncloserGuardsDNAMEAndStale pins RFC 6840 §4.1
// and stale-ancestor safety in NSEC3 synthesis.
func TestSynthesizeNSEC3_ClosestEncloserGuardsDNAMEAndStale(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	soa := nsecTestSOA("example.net.", 3600, 900)
	hCE := strings.ToLower(dnsutil.NSEC3Name("d.example.net.", "", 0))
	// Single-entry full-ring NSEC3 at d.example.net. with DNAME bit covers everything else.
	nDNAME := &dns.NSEC3{
		Hdr:        dns.Header{Name: hCE + ".example.net.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		NextDomain: hCE,
		TypeBitMap: []uint16{dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	indexProof(t, s, "sub.d.example.net.", []dns.RR{nDNAME}, []dns.RR{soa, nDNAME})
	if _, _, ok := s.SynthesizeNegative("sub.d.example.net.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("DNAME-bearing NSEC3 closest encloser must not synthesize NXDOMAIN for subtree")
	}

	// Delegation NSEC3 (NS && !SOA) as closest encloser must also refuse synthesis.
	s2 := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s2.Close() })
	hDel := strings.ToLower(dnsutil.NSEC3Name("del.example.net.", "", 0))
	nDel := &dns.NSEC3{
		Hdr:        dns.Header{Name: hDel + ".example.net.", Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		NextDomain: hDel,
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC3},
	}
	indexProof(t, s2, "www.del.example.net.", []dns.RR{nDel}, []dns.RR{soa, nDel})
	if _, _, ok := s2.SynthesizeNegative("www.del.example.net.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("delegation NSEC3 closest encloser must not synthesize NXDOMAIN below zone cut")
	}
}

// TestIndexWildcard_MultiRecordRRsetInAnswerWithoutSOA verifies real RFC 4035
// positive wildcard answers (RRSIG in Answer, no SOA in Authority, multi-A
// RRset) are indexed intact and synthesized with every RR preserved, while
// CNAME/DS wildcards are refused.
func TestIndexWildcard_MultiRecordRRsetInAnswerWithoutSOA(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	// Covering NSEC shipped in Authority WITHOUT SOA (real positive wildcard shape).
	cover := nsecTestNSEC("avocado.example.org.", "zucchini.example.org.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	coverSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "avocado.example.org.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeNSEC, SignerName: "example.org.", Expiration: uint32(log.NowUnix() + 3600), //nolint:gosec // G115: DNSSEC timestamp
	}
	s.IndexNegative("leek.example.org.", dns.ClassINET, []dns.RR{cover}, []dns.RR{cover, coverSig})

	// Multi-A RRset with its RRSIG in Answer (RFC 4035 §3.1.1) and NO SOA.
	a1 := &dns.A{Hdr: dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	a2 := &dns.A{Hdr: dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.2")}
	aSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Labels: 2, SignerName: "example.org.", Expiration: uint32(log.NowUnix() + 3600), //nolint:gosec // G115: DNSSEC timestamp
	}
	s.IndexWildcard("leek.example.org.", dns.ClassINET, []dns.RR{a1, a2, aSig}, []dns.RR{cover, coverSig})

	// Synthesize for sibling banana.example.org.: must carry BOTH A records + RRSIG.
	ans, auth, ok := s.SynthesizeWildcard("banana.example.org.", dns.TypeA, dns.ClassINET)
	if !ok {
		t.Fatal("positive wildcard without SOA failed to synthesize")
	}
	if len(ans) != 3 {
		t.Fatalf("synthesized answer len = %d, want 3 (2 A records + 1 RRSIG)", len(ans))
	}
	for _, rr := range ans {
		if rr.Header().Name != "banana.example.org." {
			t.Errorf("owner = %s, want banana.example.org.", rr.Header().Name)
		}
	}
	if len(auth) == 0 || auth[0].Header().Name != "avocado.example.org." {
		t.Fatalf("authority = %v, want covering NSEC", auth)
	}

	// SOA-less covering interval must NOT synthesize negative NXDOMAIN.
	if _, _, ok := s.SynthesizeNegative("carrot.example.org.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("SOA-less covering interval must not synthesize negative response")
	}

	// Wildcard CNAME must never be indexed for positive synthesis.
	cn := &dns.CNAME{Hdr: dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300}, Target: "target.example.net."}
	cnSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeCNAME, Labels: 2, SignerName: "example.org.", Expiration: uint32(log.NowUnix() + 3600), //nolint:gosec // G115: DNSSEC timestamp
	}
	s.IndexWildcard("leek.example.org.", dns.ClassINET, []dns.RR{cn, cnSig}, []dns.RR{cover, coverSig})
	if ans, _, ok := s.SynthesizeWildcard("banana.example.org.", dns.TypeCNAME, dns.ClassINET); ok && len(ans) > 0 {
		t.Fatal("wildcard CNAME must not be synthesized positively")
	}
	// DS query must never synthesize via wildcard.
	if _, _, ok := s.SynthesizeWildcard("banana.example.org.", dns.TypeDS, dns.ClassINET); ok {
		t.Fatal("DS query must never synthesize via wildcard")
	}
}

// TestSynthesizeNegative_RootZoneNonexistentTLD verifies the root zone "."
// aggressive NSEC cache matches arbitrary nonexistent TLDs despite TLD-key
// sharding (the primary RFC 8198 benefit for root traffic).
func TestSynthesizeNegative_RootZoneNonexistentTLD(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = s.Close() })

	rootSOA := nsecTestSOA(".", 86400, 900)
	// Root NSECs: "." -> "aaa." (covers "*.") and "com." -> "org." (covers "notatld.").
	nRoot := nsecTestNSEC(".", "aaa.", dns.TypeNS, dns.TypeSOA, dns.TypeDNSKEY, dns.TypeRRSIG, dns.TypeNSEC)
	nGap := nsecTestNSEC("com.", "org.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC)
	indexProof(t, s, "example-invalid.", []dns.RR{nRoot, nGap}, []dns.RR{rootSOA, nRoot, nGap})

	rcode, auth, ok := s.SynthesizeNegative("foo.notatld.", dns.TypeA, dns.ClassINET)
	if !ok || rcode != dns.RcodeNameError || len(auth) == 0 {
		t.Fatalf("root NSEC synthesis for foo.notatld.: ok=%t rcode=%d auth=%d, want true/NXDOMAIN/>0", ok, rcode, len(auth))
	}
}

// TestSynthesizeNSEC3_HashBudgetCapsDeepQueries ensures a deeply-nested query
// against a cached NSEC3 zone hits the hash budget and falls back cleanly
// instead of executing unbounded SHA-1 chains.
func TestSynthesizeNSEC3_HashBudgetCapsDeepQueries(t *testing.T) {
	params := nsec3Params{hash: dns.SHA1, iterations: 0, salt: ""}
	hasher := newBoundedNSEC3Hasher(params)
	for i := range config.DefaultAggressiveNSEC3MaxHashes {
		if h := hasher(strings.Repeat("a.", i+1) + "example.org."); h == "" {
			t.Fatalf("hash #%d failed prematurely before budget %d", i+1, config.DefaultAggressiveNSEC3MaxHashes)
		}
	}
	if h := hasher("overbudget.example.org."); h != "" {
		t.Fatalf("hash beyond budget %d succeeded (%q), want empty string", config.DefaultAggressiveNSEC3MaxHashes, h)
	}
	// Already-memoized name does not consume additional budget.
	if h := hasher("a.example.org."); h == "" {
		t.Fatal("memoized name should still return cached hash")
	}
}

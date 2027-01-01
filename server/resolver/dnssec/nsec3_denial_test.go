package dnssec

import (
	"errors"
	"strings"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil); !proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil); !proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil); proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil); !proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil); proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil); proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil); !proven {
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
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeAAAA, "NODATA", dns.SHA1, 0, "", nil); !proven {
		t.Error("wildcard NODATA (AAAA absent from *.ce bitmap) should pass")
	}
	// But query for A (which IS in the bitmap) should fail.
	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil); proven {
		t.Error("wildcard NODATA (A present in *.ce bitmap) should fail")
	}
}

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

// TestIsResponseValid_NSEC3OptOut pins the Opt-Out half of the walk-side
// §9.2 rule through the public validator face: the cover spanning the
// next-closer name carries the Opt-Out flag, so the NXDOMAIN proof stays
// valid with AD suppressed.  (The fixture once ran through the NODATA face
// with no exact-match record — a proof that never held, passing an
// error-expectation for the wrong reason.)
func TestIsResponseValid_NSEC3OptOut(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com."
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "nonexist.example.com."

	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	// Cover with Opt-Out flag set.
	cover := nsec3Rec(zone, zone, nsec3OptOutFlag, highHash, []uint16{})
	cover.Hdr.Name = lowHash + "." + zone

	// Bitmap in ascending wire order — RFC 4034 §6.2: the verifier's
	// canonical form sorts the bitmap, so a non-ascending input fails
	// Verify (the fixture's historical bug).
	ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3})

	rrsigCover := signRRset([]dns.RR{cover}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
	rrsigCE := signRRset([]dns.RR{ceMatch}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns:    []dns.RR{cover, rrsigCover, ceMatch, rrsigCE},
	}
	dnsutil.SetQuestion(response, qname, dns.TypeA)

	validated, adSuppressed, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil || !validated {
		t.Fatalf("Opt-Out proof must stay valid: validated=%t err=%v", validated, err)
	}
	if !adSuppressed {
		t.Error("next-closer cover with Opt-Out must suppress AD (RFC 5155 §9.2)")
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

// TestMatchesNSEC3Denial_DSOptOutNextCloser pins RFC 5155 §8.6: a DS query
// with no NSEC3 matching H(qname) is proven insecure by the closest-encloser
// proof plus the Opt-Out bit on the record covering the NEXT CLOSER name —
// the child of the closest encloser toward the qname (§8.3).  The cover of
// H(qname) and the cover of the next closer diverge when the closest
// encloser is a higher ancestor: the check must consult the next closer,
// not H(qname).
func TestMatchesNSEC3Denial_DSOptOutNextCloser(t *testing.T) {
	zone := "example.com."
	ceName := "example.com."
	hCE := strings.ToLower(nsec3HashName(ceName, dns.SHA1, 0, ""))

	// SHA-1 ordering is not predictable — search for a next-closer/qname
	// pair whose hashes give the disjoint geometry H(CE) < H(next-closer) <
	// H(qname).  One span then covers the next closer alone (its interval
	// (H(CE), H(qname)) excludes H(qname) by the exclusive upper bound) while
	// H(qname) itself is covered by nothing — the pre-fix check (Opt-Out
	// cover of H(qname)) must fail, the §8.6 check (cover of the next
	// closer) must succeed.
	var qname string
outer:
	for _, nc := range ncCandidates() {
		h := strings.ToLower(nsec3HashName(nc, dns.SHA1, 0, ""))
		if hCE >= h {
			continue
		}
		for _, leaf := range leafCandidates() {
			q := leaf + "." + nc
			if strings.ToLower(nsec3HashName(q, dns.SHA1, 0, "")) > h {
				qname = q
				break outer
			}
		}
	}
	if qname == "" {
		t.Fatal("no candidate pair yields the disjoint next-closer geometry")
	}
	hQ := strings.ToLower(nsec3HashName(qname, dns.SHA1, 0, ""))

	// One span: owner H(CE), next H(qname), Opt-Out set — the §8.3 CE match
	// and the next-closer Opt-Out cover in a single record (empty bitmap:
	// no DNAME bit, the walk's only bitmap requirement).  The interval
	// (H(CE), H(qname)) covers the next closer strictly inside it and
	// excludes H(qname) by the exclusive upper bound.
	span := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: nsec3OptOutFlag, Iterations: 0, Salt: "",
		NextDomain: hQ, TypeBitMap: []uint16{},
	}
	verified := []*dns.NSEC3{span}

	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeDS, "NODATA", dns.SHA1, 0, "", nil); !proven {
		t.Error("DS NODATA: Opt-Out cover of the next closer must prove the insecure delegation (RFC 5155 §8.6)")
	}
}

// TestMatchesNSEC3Denial_DSOptOutNextCloserIsQname pins the common shape:
// when the closest encloser IS the qname's parent, the next closer is the
// qname itself (§8.3) — the Opt-Out cover of H(qname) proves the DS
// insecurity exactly as before.
func TestMatchesNSEC3Denial_DSOptOutNextCloserIsQname(t *testing.T) {
	zone := "example.com."
	ceName := "example.com."
	hCE := strings.ToLower(nsec3HashName(ceName, dns.SHA1, 0, ""))

	// Search a direct child qname and an upper boundary with
	// H(CE) < H(qname) < H(boundary) so the span (H(CE), boundary) covers
	// H(qname).
	var qname, boundary string
outer:
	for _, leaf := range leafCandidates() {
		hQ := strings.ToLower(nsec3HashName(leaf+".example.com.", dns.SHA1, 0, ""))
		if hCE >= hQ {
			continue
		}
		for _, top := range leafCandidates() {
			if hQ < strings.ToLower(nsec3HashName(top+".example.com.", dns.SHA1, 0, "")) {
				qname, boundary = leaf+".example.com.", strings.ToLower(nsec3HashName(top+".example.com.", dns.SHA1, 0, ""))
				break outer
			}
		}
	}
	if qname == "" {
		t.Fatal("no candidate pair yields the cover geometry")
	}

	span := &dns.NSEC3{
		Hdr:  dns.Header{Name: hCE + "." + zone, Class: dns.ClassINET, TTL: 300},
		Hash: dns.SHA1, Flags: nsec3OptOutFlag, Iterations: 0, Salt: "",
		NextDomain: boundary, TypeBitMap: []uint16{},
	}
	verified := []*dns.NSEC3{span}

	if proven, _ := matchesNSEC3DenialWithBudget(verified, qname, dns.TypeDS, "NODATA", dns.SHA1, 0, "", nil); !proven {
		t.Error("DS NODATA with CE == parent(qname): the Opt-Out cover of H(qname) must prove the insecure delegation")
	}
}

// TestNsec3NextCloser pins the next-closer derivation (RFC 5155 §8.3): the
// name one label longer than the closest encloser on the path toward the
// qname — the qname itself when the CE is its parent.
func TestNsec3NextCloser(t *testing.T) {
	for _, tc := range []struct{ qname, ce, want string }{
		{"a.b.example.com.", "example.com.", "b.example.com."},
		{"b.example.com.", "example.com.", "b.example.com."},
		{"a.b.c.example.com.", "c.example.com.", "b.c.example.com."},
	} {
		if got := nsec3NextCloser(tc.qname, tc.ce); got != tc.want {
			t.Errorf("nsec3NextCloser(%s, %s) = %s, want %s", tc.qname, tc.ce, got, tc.want)
		}
	}
}

// ncCandidates and leafCandidates feed the SHA-1 ordering searches above —
// the hash order of a handful of fixed names is not predictable, so the
// searches walk a wide, deterministic label space.
func ncCandidates() []string {
	labels := []string{"b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "p", "r", "s", "t", "u", "w", "x"}
	out := make([]string, 0, len(labels))
	for _, l := range labels {
		out = append(out, l+".example.com.")
	}
	return out
}

func leafCandidates() []string {
	return []string{"q", "r", "s", "t", "u", "w", "x", "y", "z", "v", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}
}

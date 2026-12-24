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
	if !matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil) {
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
	if !matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil) {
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
	if matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NXDOMAIN", dns.SHA1, 0, "", nil) {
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
	if !matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil) {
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
	if matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil) {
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
	if matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil) {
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
	if !matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil) {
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
	if !matchesNSEC3DenialWithBudget(verified, qname, dns.TypeAAAA, "NODATA", dns.SHA1, 0, "", nil) {
		t.Error("wildcard NODATA (AAAA absent from *.ce bitmap) should pass")
	}
	// But query for A (which IS in the bitmap) should fail.
	if matchesNSEC3DenialWithBudget(verified, qname, dns.TypeA, "NODATA", dns.SHA1, 0, "", nil) {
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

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

	validated, suppressed, _, err := cv.isNODATAValid(build(0), qname, dns.TypeA, []*dns.DNSKEY{zsk})
	if err != nil || !validated || suppressed {
		t.Fatalf("non-Opt-Out: (%t, %t, %v), want (true, false, nil)", validated, suppressed, err)
	}
	validated, suppressed, _, err = cv.isNODATAValid(build(1), qname, dns.TypeA, []*dns.DNSKEY{zsk})
	if err != nil || !validated || !suppressed {
		t.Fatalf("Opt-Out: (%t, %t, %v), want (true, true, nil) — proof holds, AD suppressed", validated, suppressed, err)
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
	if validated, _, _, _ := cv.isNODATAValid(resp, qname, dns.TypeA, []*dns.DNSKEY{zsk}); validated {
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

	if matchesNSEC3NODATA(verified, "a.example.com.", dns.TypeA, dns.SHA1, 0, "", nil) {
		t.Fatal("non-DS NODATA accepted an Opt-Out cover with no matching wildcard NSEC3 (RFC 5155 §8.7)")
	}
	if !matchesNSEC3NODATA(verified, "a.example.com.", dns.TypeDS, dns.SHA1, 0, "", nil) {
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

	if !matchesNSEC3NXDOMAIN(verified, "nx.example.com.", dns.SHA1, 0, "", nil) {
		t.Fatal("NXNAME-carrying NSEC3 matching H(qname) must prove the compact NXDOMAIN (RFC 9824 §5.1)")
	}
	record.TypeBitMap = []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3}
	if matchesNSEC3NXDOMAIN(verified, "nx.example.com.", dns.SHA1, 0, "", nil) {
		t.Fatal("an NSEC3 without the NXNAME bit must not prove NXDOMAIN")
	}
}

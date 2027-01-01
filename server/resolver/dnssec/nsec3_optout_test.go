package dnssec

import (
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// The RFC 5155 §9.2 matrix for the walk-side validator: the AD bit MUST NOT
// be set only when the NSEC3 RR that covers the "next closer" name of a
// closest-encloser proof carries the Opt-Out flag — an unrelated Opt-Out
// NSEC3 in the same response, or a proof that contains no closest-encloser
// proof at all (an exact-match NODATA), must not suppress AD.

// optOutFixture is the shared NXDOMAIN rig: a universal cover spanning
// (lowHash, highHash), the CE match at the zone apex, and optional extra
// records.  coverFlags sets the cover's Opt-Out flag — the cover is the
// record that spans the next-closer and wildcard hashes, so it is the only
// record §9.2 keys on.
type optOutFixture struct {
	response *dns.Msg
	keys     []*dns.DNSKEY
}

func buildNXDOMAINFixture(coverFlags uint8, extras ...*dns.NSEC3) optOutFixture {
	zone := "example.com."
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	cover := nsec3Rec(zone, zone, coverFlags, highHash, []uint16{})
	cover.Hdr.Name = lowHash + "." + zone // universal cover
	ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3})

	ns := []dns.RR{cover, ceMatch}
	for _, extra := range extras {
		ns = append(ns, extra)
	}
	for _, rr := range []*dns.NSEC3{cover, ceMatch} {
		ns = append(ns, signRRset([]dns.RR{rr}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256))
	}
	for _, extra := range extras {
		ns = append(ns, signRRset([]dns.RR{extra}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256))
	}

	response := &dns.Msg{Rcode: dns.RcodeNameError, Ns: ns}
	dnsutil.SetQuestion(response, "nonexist.example.com.", dns.TypeA)
	return optOutFixture{response: response, keys: []*dns.DNSKEY{zsk}}
}

// unrelatedOptOutNSEC3 mints a validly-signed Opt-Out NSEC3 whose span is a
// one-character-wide interval around H(unrelated.example.com.) — signed by
// the same ZSK (so it joins the verified set) but covering none of the
// hashes the proof relies on.
func unrelatedOptOutNSEC3() *dns.NSEC3 {
	name := "unrelated.example.com."
	h := nsec3HashName(name, dns.SHA1, 0, "")
	return nsec3Rec(name, "example.com.", nsec3OptOutFlag, bumpBase32Hash(h), []uint16{dns.TypeRRSIG, dns.TypeNSEC3})
}

// bumpBase32Hash returns the smallest canonical-order successor of a base32
// hash string — a one-character-wide NSEC3 span that covers no other hash.
// The successor must stay inside the base32 alphabet: an out-of-alphabet
// next domain (e.g. 'z') fails the fork's canonical-form checks at Verify.
func bumpBase32Hash(h string) string {
	b := []byte(h)
	for i := len(b) - 1; i >= 0; i-- {
		switch {
		case b[i] < '9':
			b[i]++
		case b[i] == '9':
			b[i] = 'a'
		case b[i] < 'v':
			b[i]++
		default: // 'v' — carry into the next position
			b[i] = '0'
			continue
		}
		return string(b)
	}
	return string(b)
}

// TestNSEC3OptOutAD_UnrelatedRecordKeepsAD pins the over-suppression bug:
// an Opt-Out NSEC3 that takes no part in the closest-encloser proof must not
// suppress the AD bit — §9.2 keys on the record covering the next-closer
// name, not on any Opt-Out flag in the response (RFC 5155 §9.2).
func TestNSEC3OptOutAD_UnrelatedRecordKeepsAD(t *testing.T) {
	f := buildNXDOMAINFixture(0, unrelatedOptOutNSEC3())
	cv := NewCryptoValidator(nil)
	validated, adSuppressed, _, err := cv.IsResponseValid(f.response, f.keys)
	if err != nil || !validated {
		t.Fatalf("proof must validate: validated=%t err=%v", validated, err)
	}
	if adSuppressed {
		t.Error("an unrelated Opt-Out NSEC3 suppressed AD — RFC 5155 §9.2 keys on the next-closer cover only")
	}
}

// TestNSEC3OptOutAD_NextCloserCoverSuppressesAD pins the rule's positive
// half: when the cover spanning the next-closer name (and the wildcard)
// carries the Opt-Out flag, AD is suppressed (RFC 5155 §9.2).
func TestNSEC3OptOutAD_NextCloserCoverSuppressesAD(t *testing.T) {
	f := buildNXDOMAINFixture(nsec3OptOutFlag)
	cv := NewCryptoValidator(nil)
	validated, adSuppressed, _, err := cv.IsResponseValid(f.response, f.keys)
	if err != nil || !validated {
		t.Fatalf("Opt-Out proof must stay valid: validated=%t err=%v", validated, err)
	}
	if !adSuppressed {
		t.Error("next-closer cover with Opt-Out must suppress AD (RFC 5155 §9.2)")
	}
}

// TestNSEC3OptOutAD_ExactMatchNODATAKeepsAD pins the NODATA half: a §8.5
// exact-match proof contains no closest-encloser proof, so an Opt-Out flag
// on the matching record itself must not suppress AD (RFC 5155 §9.2).
func TestNSEC3OptOutAD_ExactMatchNODATAKeepsAD(t *testing.T) {
	zone := "example.com."
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "www.example.com."
	match := nsec3Rec(qname, zone, nsec3OptOutFlag, nsec3HashName(qname, dns.SHA1, 0, ""), []uint16{dns.TypeRRSIG, dns.TypeNSEC3})
	rrsig := signRRset([]dns.RR{match}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{Rcode: dns.RcodeSuccess, Ns: []dns.RR{match, rrsig}}
	dnsutil.SetQuestion(response, qname, dns.TypeA)

	cv := NewCryptoValidator(nil)
	validated, adSuppressed, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil || !validated {
		t.Fatalf("exact-match NODATA must validate: validated=%t err=%v", validated, err)
	}
	if adSuppressed {
		t.Error("an exact-match NODATA proof carries no closest-encloser proof — Opt-Out on the match must not suppress AD (RFC 5155 §9.2)")
	}
}

// TestNSEC3OptOutAD_WildcardNODATAFollowsCover pins the §8.7 wildcard NODATA
// path: the proof contains a closest-encloser proof, so AD follows the
// Opt-Out flag of the record covering the next-closer name — suppressed when
// that cover opts out, kept when it does not (RFC 5155 §9.2).
func TestNSEC3OptOutAD_WildcardNODATAFollowsCover(t *testing.T) {
	for _, tt := range []struct {
		name       string
		coverFlags uint8
		suppressed bool
	}{
		{"cover without opt-out keeps AD", 0, false},
		{"cover with opt-out suppresses AD", nsec3OptOutFlag, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			zone := "example.com."
			_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
			zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

			qname := "x.example.com."
			lowHash := strings.Repeat("0", 32)
			highHash := strings.Repeat("V", 32)
			cover := nsec3Rec(zone, zone, tt.coverFlags, highHash, []uint16{})
			cover.Hdr.Name = lowHash + "." + zone
			ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3})
			// The wildcard exists but carries no A — a valid NODATA via §8.7.
			wildcard := nsec3Rec("*.example.com.", zone, 0, nsec3HashName("*.example.com.", dns.SHA1, 0, ""), []uint16{dns.TypeTXT, dns.TypeRRSIG, dns.TypeNSEC3})

			ns := []dns.RR{}
			for _, rr := range []*dns.NSEC3{cover, ceMatch, wildcard} {
				ns = append(ns, rr, signRRset([]dns.RR{rr}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256))
			}
			response := &dns.Msg{Rcode: dns.RcodeSuccess, Ns: ns}
			dnsutil.SetQuestion(response, qname, dns.TypeA)

			cv := NewCryptoValidator(nil)
			validated, adSuppressed, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
			if err != nil || !validated {
				t.Fatalf("wildcard NODATA must validate: validated=%t err=%v", validated, err)
			}
			if adSuppressed != tt.suppressed {
				t.Errorf("adSuppressed = %t, want %t (RFC 5155 §9.2)", adSuppressed, tt.suppressed)
			}
		})
	}
}

// TestNSEC3OptOutAD_DSOptOutDelegationSuppressesAD pins §8.6: a DS query
// proven insecure by an Opt-Out cover of the next-closer name is exactly the
// §9.2 shape — valid, with AD suppressed (RFC 5155 §8.6/§9.2).
func TestNSEC3OptOutAD_DSOptOutDelegationSuppressesAD(t *testing.T) {
	zone := "example.com."
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "del.example.com."
	lowHash := strings.Repeat("0", 32)
	highHash := strings.Repeat("V", 32)
	cover := nsec3Rec(zone, zone, nsec3OptOutFlag, highHash, []uint16{})
	cover.Hdr.Name = lowHash + "." + zone
	ceMatch := nsec3Rec(zone, zone, 0, nsec3HashName(zone, dns.SHA1, 0, ""), []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC3})

	ns := []dns.RR{}
	for _, rr := range []*dns.NSEC3{cover, ceMatch} {
		ns = append(ns, rr, signRRset([]dns.RR{rr}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256))
	}
	response := &dns.Msg{Rcode: dns.RcodeSuccess, Ns: ns}
	dnsutil.SetQuestion(response, qname, dns.TypeDS)

	cv := NewCryptoValidator(nil)
	validated, adSuppressed, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil || !validated {
		t.Fatalf("§8.6 DS proof must validate: validated=%t err=%v", validated, err)
	}
	if !adSuppressed {
		t.Error("an Opt-Out cover of the next-closer name proving a DS absence must suppress AD (RFC 5155 §8.6/§9.2)")
	}
}

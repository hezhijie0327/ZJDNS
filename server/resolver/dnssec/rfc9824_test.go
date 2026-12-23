// RFC 9824 — Compact Denial of Existence: the NXNAME pseudo-type as a denial.

package dnssec

import (
	"context"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestHasCompactNXNAME verifies RFC 9824 NXNAME(128) signal detection in
// NSEC and NSEC3 type bitmaps.
func TestHasCompactNXNAME(t *testing.T) {
	// NSEC carrying the NXNAME bit (compact NODATA for a nonexistent name).
	compact := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC{
			Hdr:        dns.Header{Name: "nonexistent.example.com.", Class: dns.ClassINET, TTL: 300},
			NextDomain: "\x00nonexistent.example.com.", TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
		}},
	}
	if !HasCompactNXNAME(compact) {
		t.Error("NSEC with NXNAME bit must be detected")
	}

	// NSEC3 variant.
	compact3 := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC3{
			Hdr:  dns.Header{Name: "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.com.", Class: dns.ClassINET, TTL: 300},
			Hash: 1, Iterations: 5, Salt: "aabb", NextDomain: "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom", TypeBitMap: []uint16{dns.TypeNXNAME},
		}},
	}
	if !HasCompactNXNAME(compact3) {
		t.Error("NSEC3 with NXNAME bit must be detected")
	}

	// Ordinary NODATA (no NXNAME).
	plain := &dns.Msg{
		Ns: []dns.RR{&dns.NSEC{
			Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			NextDomain: "zulu.example.com.", TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
		}},
	}
	if HasCompactNXNAME(plain) {
		t.Error("ordinary NODATA must not be flagged as compact NXNAME")
	}

	// Empty response.
	if HasCompactNXNAME(&dns.Msg{}) {
		t.Error("empty response must not be flagged")
	}
}

// TestCompactNODATA_ValidatesAsDenial verifies the compact NODATA proof shape
// (owner = qname, NXNAME in bitmap) validates as a denial-of-existence — the
// §5.1 rcode restoration happens at the resolver level.
func TestCompactNODATA_ValidatesAsDenial(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "signed.example.com"
	_, _ = genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)

	qname := "nonexistent.signed.example.com."
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300},
		NextDomain: "\x00" + qname, TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
	}
	rrsig := signRRset([]dns.RR{nsec}, zone, zskPriv, zsk.KeyTag(), dns.ECDSAP256SHA256)

	// Compact NODATA: NOERROR + empty answer + matching NSEC with NXNAME.
	response := &dns.Msg{
		Rcode: dns.RcodeSuccess,
		Ns:    []dns.RR{nsec, rrsig},
	}
	dnsutil.SetQuestion(response, dnsutil.Fqdn(qname), dns.TypeA)
	verified, _, _, err := cv.IsResponseValid(response, []*dns.DNSKEY{zsk})
	if err != nil {
		t.Errorf("compact NODATA with signed NSEC should validate: %v", err)
	}
	if !verified {
		t.Error("compact NODATA should be verified")
	}
	if !HasCompactNXNAME(response) {
		t.Error("compact NODATA response must carry the NXNAME signal")
	}
}

// TestIsResponseValid_CompactNXNAME_NXDOMAIN is the X4-2 recursive-walk arm:
// the restored NXDOMAIN's single NXNAME-carrying NSEC matching the qname
// validates the denial (RFC 9824 §5.1) instead of failing as NSEC Missing.
func TestIsResponseValid_CompactNXNAME_NXDOMAIN(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "example.com"
	ksk, priv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	keys := []*dns.DNSKEY{ksk}

	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: dnsutil.Fqdn("nx.example.com"), Class: dns.ClassINET, TTL: 300},
		NextDomain: dnsutil.Fqdn("zzz.example.com"),
		TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
	}
	sig := signRRset([]dns.RR{nsec}, zone, priv, ksk.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Question: []dns.RR{&dns.A{
			Hdr: dns.Header{Name: dnsutil.Fqdn("nx.example.com"), Class: dns.ClassINET},
		}},
		Ns: []dns.RR{nsec, sig},
	}

	validated, _, proof, err := cv.IsResponseValid(response, keys)
	if err != nil || !validated {
		t.Fatalf("compact NXDOMAIN via NXNAME-matching NSEC: validated=%t err=%v, want true/nil", validated, err)
	}
	if len(proof) == 0 {
		t.Fatal("the compact NXDOMAIN proof must carry the verified NSEC for RFC 8198 aggressive caching")
	}
}

// TestValidateResponse_CompactNXNAME_NXDOMAIN is the X4-2 red test: ZJDNS
// sends CO=1 (RFC 9824 §5.1), so a compact-answer authority restores
// NXDOMAIN for a nonexistent name with a SINGLE NSEC whose owner equals the
// qname and whose bitmap carries the NXNAME pseudo-type.  That NSEC is the
// whole proof (§3) — rejecting it as unproven marked every such NXDOMAIN
// ChainBogus (EDE 12, SERVFAIL under dnssec_enforce).
func TestValidateResponse_CompactNXNAME_NXDOMAIN(t *testing.T) {
	env := newChainTestEnv(t)
	nsec := env.child.signedNSEC(t, "nx.child.", "zzz.child.", dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("nx.child.", dns.TypeA, dns.RcodeNameError, nil, nsec), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("compact NXDOMAIN via NXNAME-matching NSEC: status=%d err=%v (ede=%d), want ChainSecure",
			res.Status, res.Err, res.EDECode)
	}
	if res.DenialProof == nil {
		t.Fatal("the compact NXDOMAIN proof must feed the RFC 8198 aggressive-negative index")
	}
}

// RFC 9824 §5.1 (compact denial): a CO-signaled answer's restored NXDOMAIN
// carries ONE NSEC3 matching H(qname) whose bitmap sets the NXNAME
// pseudo-type — the NSEC3 counterpart of the NSEC shape nsecProvesNXDOMAIN
// already accepts.  The chain validator returned not-proven for it, so a
// validating ZJDNS forwarding to an RFC 9824 §5.1 authority (a ZJDNS
// cascade included — restoreCompactNXNAME emits exactly this shape)
// classified every compact NXDOMAIN in an NSEC3 zone bogus.
func TestValidateResponse_NSEC3CompactNXNAME(t *testing.T) {
	env := newChainTestEnv(t)
	next := strings.ToLower(dnsutil.NSEC3Name(dnsutil.Canonical(dnsutil.Fqdn("zzz.child.")), "", 0))
	nsec3 := env.child.signedNSEC3(t, "nx.child.", next, 0, dns.TypeRRSIG, dns.TypeNSEC3, dns.TypeNXNAME)
	res := env.cv.ValidateResponse(context.Background(),
		makeResponse("nx.child.", dns.TypeA, dns.RcodeNameError, nil, nsec3), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("NSEC3 compact NXNAME NXDOMAIN: status=%d err=%v, want ChainSecure (RFC 9824 §5.1)", res.Status, res.Err)
	}

	// A matching NSEC3 WITHOUT the NXNAME bit stays unproven (it cannot
	// prove its own nonexistence).
	plain := env.child.signedNSEC3(t, "nx2.child.", next, 0, dns.TypeRRSIG, dns.TypeNSEC3)
	resPlain := env.cv.ValidateResponse(context.Background(),
		makeResponse("nx2.child.", dns.TypeA, dns.RcodeNameError, nil, plain), "u1", env.lookup)
	if resPlain.Status != ChainBogus {
		t.Fatalf("NSEC3 match without NXNAME: status=%d, want ChainBogus", resPlain.Status)
	}
}

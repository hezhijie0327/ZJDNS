// Draft-westerbaan-dnssec-mldsa §8.2 guard coverage for the delegation-trust
// verification sites (dnssec_trust.go): the DS RRset and the no-DS denial are
// parent-zone data — they ride the same downgrade exposure as the three
// enforced funnels (an attacker with the parent's classical key strips the
// ML-DSA signatures and re-signs, e.g. rewriting the child's DS).
package resolver

import (
	"context"
	"testing"

	"codeberg.org/miekg/dns"
)

// mldsaAdvertisement builds a DS advertising ML-DSA-44 (algorithm 18) for
// zone — the authenticated previous-level advertisement the guard reads.
func mldsaAdvertisement(zone string) *dns.DS {
	return &dns.DS{
		Hdr:        dns.Header{Name: zone, Class: dns.ClassINET, TTL: 300},
		KeyTag:     2371,
		Algorithm:  dns.MLDSA44,
		DigestType: dns.SHA256,
	}
}

// TestVerifyDelegationDSRRSIG_MLDSADowngradeGuard pins the 4th funnel: a
// classically-verified DS RRset under a parent whose own DS advertises
// ML-DSA-44 must be refused — without the guard, an attacker holding the
// parent's classical key strips the ML-DSA signature and re-signs the child's
// DS to point at attacker-controlled keys.
func TestVerifyDelegationDSRRSIG_MLDSADowngradeGuard(t *testing.T) {
	parentZone := "example.com."
	childZone := "sub.example.com."
	parentKey, parentPriv := genTestKey(parentZone, 256)
	childKey, _ := genTestKey(childZone, 256)

	ds := childKey.ToDS(dns.SHA256)
	ds.Hdr = dns.Header{Name: childZone, Class: dns.ClassINET, TTL: 300}
	dsRRSIG := signRRset([]dns.RR{ds}, parentZone, parentPriv, parentKey.KeyTag())

	resp := new(dns.Msg)
	resp.Answer = []dns.RR{ds, dsRRSIG}

	rr := newTestRecursive()
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{parentKey},
		// The PARENT's own authenticated DS advertises ML-DSA-44: the
		// parent's data (this DS RRset for the child included) must carry a
		// valid algorithm-18 signature.
		childDS: []*dns.DS{mldsaAdvertisement(parentZone)},
	}

	got := rr.verifyDelegationDSRRSIG(resp, childZone, chain, []*dns.DS{ds})
	if len(got) != 0 {
		t.Fatal("classical-only DS verification accepted under an algorithm-18 advertisement — the delegation-trust site misses the draft §8.2 guard")
	}
}

// TestVerifyDelegationDSRRSIG_NoAdvertisementStillVerifies pins the no-op
// half: without an ML-DSA advertisement in the parent's DS the classical
// verification is accepted as before.
func TestVerifyDelegationDSRRSIG_NoAdvertisementStillVerifies(t *testing.T) {
	parentZone := "example.com."
	childZone := "sub.example.com."
	parentKey, parentPriv := genTestKey(parentZone, 256)
	childKey, _ := genTestKey(childZone, 256)

	ds := childKey.ToDS(dns.SHA256)
	ds.Hdr = dns.Header{Name: childZone, Class: dns.ClassINET, TTL: 300}
	dsRRSIG := signRRset([]dns.RR{ds}, parentZone, parentPriv, parentKey.KeyTag())

	resp := new(dns.Msg)
	resp.Answer = []dns.RR{ds, dsRRSIG}

	rr := newTestRecursive()
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{parentKey},
		childDS:     nil, // no advertisement — the guard does not apply
	}

	got := rr.verifyDelegationDSRRSIG(resp, childZone, chain, []*dns.DS{ds})
	if len(got) != 1 || got[0].KeyTag != ds.KeyTag {
		t.Fatalf("verified DS = %v, want the classically verified record when no advertisement demands algorithm 18", got)
	}
}

// TestVerifyNoDSInParent_DenialDowngradeGuard pins the denial site: a
// classically-verified NSEC no-DS denial from a parent whose own DS advertises
// ML-DSA-44 must not count as a valid insecure-delegation proof.
func TestVerifyNoDSInParent_DenialDowngradeGuard(t *testing.T) {
	parentZone := "example.com."
	childZone := "sub.example.com."
	parentKey, parentPriv := genTestKey(parentZone, 256)

	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: childZone, Class: dns.ClassINET, TTL: 300},
		NextDomain: "sub2.example.com.",
		TypeBitMap: []uint16{dns.TypeNS}, // the delegation NS bit (RFC 4035 §5.2)
	}
	nsecRRSIG := signRRset([]dns.RR{nsec}, parentZone, parentPriv, parentKey.KeyTag())

	addr := startMockDNS(t, dns.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, req *dns.Msg) {
		m := replyMsg(req)
		if len(req.Question) == 1 && dns.RRToType(req.Question[0]) == dns.TypeDS {
			m.Ns = []dns.RR{nsec, nsecRRSIG}
		}
		writeMsg(w, m)
	}))

	rr := newTestRecursive()
	setTestBuildMsg(rr)
	chain := &dnssecChain{
		zoneDNSKEYs: []*dns.DNSKEY{parentKey},
		childDS:     []*dns.DS{mldsaAdvertisement(parentZone)},
	}

	noDS, raced := rr.verifyNoDSInParent(context.Background(), []string{addr}, childZone, parentZone, chain)
	if raced {
		t.Fatal("raced must be false for a denial answer")
	}
	if noDS {
		t.Fatal("classical-only NSEC denial accepted under an algorithm-18 advertisement — the denial site misses the draft §8.2 guard")
	}
}

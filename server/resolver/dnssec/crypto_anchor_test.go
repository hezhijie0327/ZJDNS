package dnssec

import (
	"context"
	"testing"

	"codeberg.org/miekg/dns"
)

// A trust point whose every tracked anchor sits in revoked/removed state is
// the RFC 5011 §5 deleted state: the zone reads insecure from here on.  The
// trustedRootKeys fallback to the configured set used to hand validation the
// very keys the store holds as revoked — a §5 state resurrected as trust.
func TestTrustedRootKeysDeletedTrustPoint(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	cv := NewCryptoValidator(nil)
	cv.SetRootKeys([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{&revoked}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, rrset)}
	cv.ObserveRootDNSKEY(rrset, sigs, []*dns.DNSKEY{ksk})

	if cv.HasTrustAnchors() {
		t.Fatal("deleted trust point (RFC 5011 §5) must not keep usable anchors")
	}
}

// The §5 deleted trust point must yield an INSECURE verdict, not bogus:
// the RFC deletes the trust point ("treated as if it was never
// configured") and the root zone has no superior, so data at and below
// reads insecure (rfc5011.txt:437-441).  No cryptography runs in this
// state, so it must not carry a validation-verdict EDE either — the stats
// journal would otherwise inflate bogus with a state the validator never
// verified anything about.
func TestValidateResponseDeletedTrustPointInsecure(t *testing.T) {
	ksk, kskSigner := makeRootKey(t)
	cv := NewCryptoValidator(nil)
	cv.SetRootKeys([]*dns.DNSKEY{ksk})

	revoked := *ksk
	revoked.Flags |= dnsFlagRevoke
	rrset := []*dns.DNSKEY{&revoked}
	sigs := []*dns.RRSIG{signRootRRset(t, kskSigner, &revoked, rrset)}
	cv.ObserveRootDNSKEY(rrset, sigs, []*dns.DNSKEY{ksk})

	resp := new(dns.Msg)
	resp.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	res := cv.ValidateResponse(context.Background(), resp, "example.com.", nil)
	if res.Status != ChainInsecure {
		t.Fatalf("deleted trust point verdict = %v, want ChainInsecure (RFC 5011 §5)", res.Status)
	}
	if res.EDECode != 0 {
		t.Fatalf("deleted trust point carried EDE %d — an insecure posture is not a data verdict", res.EDECode)
	}

	// The never-seeded validator keeps the fail-closed bogus verdict: no
	// configured anchor means no trust start point at all.
	cv2 := NewCryptoValidator(nil)
	res2 := cv2.ValidateResponse(context.Background(), resp, "example.com.", nil)
	if res2.Status != ChainBogus || res2.EDECode != dns.ExtendedErrorDNSKEYMissing {
		t.Fatalf("unseeded validator verdict = %v (ede=%d), want bogus/DNSKEY-missing", res2.Status, res2.EDECode)
	}
}

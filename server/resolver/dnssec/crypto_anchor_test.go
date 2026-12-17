package dnssec

import (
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

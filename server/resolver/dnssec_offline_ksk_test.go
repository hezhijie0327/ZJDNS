package resolver

import (
	"context"
	"crypto/ecdsa"
	"testing"
	"time"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"

	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// signWithValidity is signRRset with an explicit validity window.
func signWithValidity(rrset []dns.RR, signer string, priv *ecdsa.PrivateKey, keyTag uint16, exp, inc time.Time) *dns.RRSIG {
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(signer), Class: dns.ClassINET, TTL: 3600},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      uint8(dnsutil.Labels(rrset[0].Header().Name)), //nolint:gosec // G115: DNS label count — max 127 fits uint8
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  uint32(exp.Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(inc.Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      keyTag,
		SignerName:  dnsutil.Fqdn(signer),
	}
	_ = rrsig.Sign(priv, rrset, &dns.SignOption{})
	return rrsig
}

// TestFetchZoneDNSKEYs_TrustShapes pins which DNSKEY shapes a secure
// delegation authenticates — RFC 4035 §5.2: a key matching the parent DS must
// sign the whole RRset — end to end through fetchZoneDNSKEYs. It covers the
// conventional offline-KSK deployment (the KSK is kept offline but published
// in the RRset, under a long-lived RRSIG) and its rollover shapes, and it
// pins the boundary: a KSK absent from the RRset is never trusted. That case
// once carried a CDS/CDNSKEY "recovery" path (RFC 7344); it could not change
// a verdict, because RFC 7344 addresses the parental agent, not the
// validator, and nothing signed by an unpublished key is verifiable here.
func TestFetchZoneDNSKEYs_TrustShapes(t *testing.T) {
	zone := "example.com."
	servers := []string{"10.0.0.1:53"}

	type shape struct {
		name     string
		parentDS []*dns.DS
		keys     []dns.RR
		sigs     func(rrset []dns.RR) []*dns.RRSIG
		trusted  bool
	}
	kskA, privA := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	kskB, privB := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	zskNew, _ := genTestKey(zone, dns.FlagZONE) // pre-published, signs nothing yet
	rogue, roguePriv := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	now := time.Now()
	signedBy := func(priv *ecdsa.PrivateKey, tag uint16) func([]dns.RR) []*dns.RRSIG {
		return func(rrset []dns.RR) []*dns.RRSIG { return []*dns.RRSIG{signRRset(rrset, zone, priv, tag)} }
	}

	shapes := []shape{
		{
			"KSK published and signing the RRset",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{kskA, zsk},
			signedBy(privA, kskA.KeyTag()), true,
		},
		{
			"long-lived DNSKEY signature: signed 20 days ago, valid for 30 more",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{kskA, zsk},
			func(rrset []dns.RR) []*dns.RRSIG {
				return []*dns.RRSIG{signWithValidity(rrset, zone, privA, kskA.KeyTag(), now.Add(30*24*time.Hour), now.Add(-20*24*time.Hour))}
			}, true,
		},
		{
			"KSK rollover: parent holds old and new DS, only the new KSK is published",
			[]*dns.DS{kskA.ToDS(dns.SHA256), kskB.ToDS(dns.SHA256)},
			[]dns.RR{kskB, zsk},
			signedBy(privB, kskB.KeyTag()), true,
		},
		{
			"KSK rollover: both KSKs published, the old one still signs",
			[]*dns.DS{kskA.ToDS(dns.SHA256), kskB.ToDS(dns.SHA256)},
			[]dns.RR{kskA, kskB, zsk},
			signedBy(privA, kskA.KeyTag()), true,
		},
		{
			"pre-published ZSK in the RRset signs nothing (RFC 6840 §5.11)",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{kskA, zsk, zskNew},
			signedBy(privA, kskA.KeyTag()), true,
		},
		{
			"DNSKEY signature expired",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{kskA, zsk},
			func(rrset []dns.RR) []*dns.RRSIG {
				return []*dns.RRSIG{signWithValidity(rrset, zone, privA, kskA.KeyTag(), now.Add(-time.Hour), now.Add(-48*time.Hour))}
			}, false,
		},
		{
			"KSK absent from the RRset: nothing from the parent authenticates the ZSK",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{zsk},
			signedBy(zskPriv, zsk.KeyTag()), false,
		},
		{
			"KSK published but only the ZSK signs",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{kskA, zsk},
			signedBy(zskPriv, zsk.KeyTag()), false,
		},
		{
			"injection: a rogue key self-signs the modified set",
			[]*dns.DS{kskA.ToDS(dns.SHA256)},
			[]dns.RR{rogue, zsk},
			signedBy(roguePriv, rogue.KeyTag()), false,
		},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			answer := append([]dns.RR{}, sh.keys...)
			for _, sig := range sh.sigs(sh.keys) {
				answer = append(answer, sig)
			}
			client := &fakeNSClient{handlers: map[string]nsScriptHandler{
				servers[0]: func(_ context.Context, msg *dns.Msg) *transport.Result {
					res := nsReply(msg, dns.RcodeSuccess)
					if dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
						res.Response.Answer = answer
					}
					return res
				},
			}}
			r := newTestRecursiveNS(client)
			r.resolver.validator = &Validator{Crypto: dnssec.NewCryptoValidator(nil), Poisonguard: &defense.Detector{}}

			chain := &dnssecChain{childDS: sh.parentDS}
			r.fetchZoneDNSKEYs(context.Background(), servers, zone, chain)

			if trusted := len(chain.zoneDNSKEYs) > 0; trusted != sh.trusted {
				t.Fatalf("fetchZoneDNSKEYs trusted = %t, want %t (keys=%d)", trusted, sh.trusted, len(chain.zoneDNSKEYs))
			}
		})
	}
}

package middleware

import (
	"context"
	"crypto"
	"encoding/base64"
	"net"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/handler"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
	dnsforkutil "codeberg.org/miekg/dns/dnsutil"
)

// A validated synthesized response (RFC 8198 / RFC 8020) stored with
// validated=true must live no longer than its proof's remaining signature
// validity (RFC 4035 §5.3.3) — the same cap the StoreIfCacheable funnel
// applies to every other validated write.  serveSynthesized was the one
// cache writer that skipped it, so a long negative SOA TTL kept serving
// expired-signature NSEC proofs (downstream validators read bogus) until
// entry expiry.
func TestServeSynthesizedCapsValidatedTTL(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	defer func() { _ = store.Close() }()
	m := &CacheLookup{store: store}

	zone := "example.com."
	soa := &dns.SOA{
		Hdr:     dns.Header{Name: zone, Class: dns.ClassINET, TTL: 86400},
		Ns:      "ns1.example.com.",
		Mbox:    "hostmaster.example.com.",
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minttl:  86400,
	}
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: zone, Class: dns.ClassINET, TTL: 86400},
		NextDomain: "z.example.com.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
	}

	key := &dns.DNSKEY{
		Hdr:       dns.Header{Name: zone, Class: dns.ClassINET, TTL: 3600},
		Flags:     dns.FlagSEP | dns.FlagZONE,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := key.Generate(256)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer := priv.(crypto.Signer)

	// The cap measures "now" with log.NowUnix() — the cached, second-granular
	// clock every TTL here lives on — so the validity window is laid out on
	// that clock too: taken against time.Now(), which runs up to a second
	// ahead of the cache, the cap came out 3601 now and then.
	now := log.NowUnix()
	sig := func(covered uint16, rr dns.RR) *dns.RRSIG {
		s := &dns.RRSIG{
			Hdr:         dns.Header{Name: zone, Class: dns.ClassINET, TTL: 86400},
			TypeCovered: covered,
			Algorithm:   dns.ECDSAP256SHA256,
			Labels:      uint8(dnsforkutil.Labels(zone)), //nolint:gosec // G115: DNS label count — protocol-bounded byte
			OrigTTL:     86400,
			Inception:   uint32(now - 3600), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
			Expiration:  uint32(now + 3600), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
			KeyTag:      key.KeyTag(),
			SignerName:  zone,
			Signature:   base64.StdEncoding.EncodeToString(make([]byte, 64)),
		}
		if err := s.Sign(signer, []dns.RR{rr}, &dns.SignOption{}); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return s
	}

	authority := []dns.RR{soa, sig(dns.TypeSOA, soa), nsec, sig(dns.TypeNSEC, nsec)}

	req := dnsforkutil.SetQuestion(new(dns.Msg), zone, dns.TypeAAAA)
	qctx := initQuestion(&handler.QueryContext{
		Req:              req,
		Qname:            dnsutil.Canonical(zone),
		Qtype:            dns.TypeAAAA,
		Qclass:           dns.ClassINET,
		ClientIP:         net.IPv4(192, 0, 2, 9),
		Resolved:         true,
		ResolutionResult: &resolver.QueryResult{Rcode: dns.RcodeNameError},
	})
	reachedNext := false
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error {
		reachedNext = true
		return nil
	})

	if err := m.serveSynthesized(context.Background(), qctx, nil, authority, dns.RcodeNameError, true, next); err != nil {
		t.Fatalf("serveSynthesized: %v", err)
	}
	if reachedNext {
		t.Fatal("the synthesized entry must serve from the store, not fall through")
	}
	entry, found, expired := store.Get(dnsutil.Canonical(zone), dns.TypeAAAA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("synthesized entry missing (found=%t, expired=%t)", found, expired)
	}
	defer func() {
		entry.ReleaseOffsets()
	}()

	if entry.TTL > 3600 {
		t.Fatalf("validated synthesized entry TTL %d exceeds the proof's remaining validity (3600) — RFC 4035 §5.3.3 cap skipped", entry.TTL)
	}
}

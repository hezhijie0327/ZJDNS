package resolver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"

	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"github.com/emmansun/gmsm/sm2"
)

// sm2OfflineKSK generates the offline KSK an RFC 7344 child publishes as a
// CDNSKEY: an SM2 key under the RFC 9563 §4.1 "x | y" public-key encoding.
func sm2OfflineKSK(t *testing.T, zone string) *dns.DNSKEY {
	t.Helper()
	priv, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SM2 key: %v", err)
	}
	// Raw X/Y access: PublicKey.Bytes() only supports the NIST curves.
	x := priv.PublicKey.X.FillBytes(make([]byte, 32)) //nolint:staticcheck // SA1019: SM2 is not a NIST curve — Bytes() rejects it
	y := priv.PublicKey.Y.FillBytes(make([]byte, 32)) //nolint:staticcheck // SA1019: SM2 is not a NIST curve — Bytes() rejects it
	return &dns.DNSKEY{
		Hdr:       dns.Header{Name: zone, Class: dns.ClassINET, TTL: 3600},
		Flags:     dns.FlagSEP | dns.FlagZONE,
		Protocol:  3,
		Algorithm: dns.SM2SM3,
		PublicKey: base64.StdEncoding.EncodeToString(append(x, y...)),
	}
}

// TestVerifyViaCDNSKEY_DigestTypes pins the RFC 7344 §3.2 offline-KSK
// recovery across the DS digest types: a child's CDNSKEY must match a parent
// DS under SM3 (RFC 9563 digest type 6) as it does under SHA-256. This path
// used to call ToDS directly, which cannot compute SM3, so an SM3 DS never
// matched a CDNSKEY-only child. A tampered digest must still miss.
func TestVerifyViaCDNSKEY_DigestTypes(t *testing.T) {
	zone := "example.com."
	servers := []string{"10.0.0.1:53"}
	ksk := sm2OfflineKSK(t, zone)
	cdnskey := &dns.CDNSKEY{DNSKEY: *ksk}

	sm3DS := dnssec.ComputeDS(ksk, dns.SM3)
	tampered := *sm3DS
	tampered.Digest = "00" + tampered.Digest[2:]

	tests := []struct {
		name     string
		parentDS *dns.DS
		want     bool
	}{
		{"SHA-256 DS matches", ksk.ToDS(dns.SHA256), true},
		{"SM3 DS matches", sm3DS, true},
		{"tampered SM3 DS misses", &tampered, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &fakeNSClient{handlers: map[string]nsScriptHandler{
				servers[0]: func(_ context.Context, msg *dns.Msg) *transport.Result {
					result := nsReply(msg, dns.RcodeSuccess)
					result.Response.Answer = append(result.Response.Answer, cdnskey)
					return result
				},
			}}
			r := newTestRecursiveNS(client)
			r.resolver.validator = &Validator{Crypto: dnssec.NewCryptoValidator(nil), Poisonguard: &defense.Detector{}}

			got := r.verifyViaCDNSKEY(context.Background(), servers, zone, &dnssecChain{childDS: []*dns.DS{tt.parentDS}})
			if (got != nil) != tt.want {
				t.Fatalf("verifyViaCDNSKEY matched = %t, want %t", got != nil, tt.want)
			}
		})
	}
}

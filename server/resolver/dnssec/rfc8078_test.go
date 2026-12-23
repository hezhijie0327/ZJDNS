package dnssec

// RFC 8078 §4 — the one clause of the CDS/CDNSKEY specifications that
// addresses a validator: algorithm 0 is never a valid signature algorithm, a
// DNSKEY or DS carrying it is unknown, and the zone reads as unsigned unless
// other algorithms are present. The delete signals themselves are ordinary
// records (RFC 7344 §3.1: resolvers perform no special processing).

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

// deleteDS is algorithm 0 in a DS. RFC 8078 §4 keeps the value reserved for
// DS and DNSKEY, so a parent should never publish it there — a validator must
// still take it as unknown rather than fail or trust it.
func deleteDS() *dns.DS {
	return &dns.DS{
		Hdr:        dns.Header{Name: "child.", Class: dns.ClassINET, TTL: 3600},
		KeyTag:     0,
		Algorithm:  0,
		DigestType: 0,
		Digest:     "00",
	}
}

// TestValidateResponse_RFC8078AlgorithmZero pins the three shapes §4 names:
// algorithm 0 alone makes the delegation unsigned, a supported DS beside it
// keeps the zone secure, and an algorithm 0 DNSKEY inside a signed RRset is
// ignored (RFC 6840 §5.11 — no insistence that every DNSKEY works).
func TestValidateResponse_RFC8078AlgorithmZero(t *testing.T) {
	tests := []struct {
		name    string
		arrange func(t *testing.T, env *chainTestEnv)
		want    ChainStatus
	}{
		{"algorithm 0 alone reads as an unsigned delegation", func(t *testing.T, env *chainTestEnv) {
			ds := deleteDS()
			env.answers[rrsetKey{"child.", dns.TypeDS}] = []dns.RR{ds, env.root.sign(t, []dns.RR{ds}, false)}
		}, ChainInsecure},
		{"algorithm 0 beside a supported DS keeps the zone secure", func(t *testing.T, env *chainTestEnv) {
			supported := env.child.ksk.ToDS(dns.SHA256)
			supported.Hdr.TTL = 3600
			rrset := []dns.RR{deleteDS(), supported}
			env.answers[rrsetKey{"child.", dns.TypeDS}] = append(rrset, env.root.sign(t, rrset, false))
		}, ChainSecure},
		{"an algorithm 0 DNSKEY inside a signed RRset is ignored", func(t *testing.T, env *chainTestEnv) {
			unknown := &dns.DNSKEY{
				Hdr:       dns.Header{Name: "child.", Class: dns.ClassINET, TTL: 3600},
				Flags:     dns.FlagZONE,
				Protocol:  3,
				Algorithm: 0,
				PublicKey: "AA==",
			}
			rrset := []dns.RR{env.child.ksk, env.child.zsk, unknown}
			env.answers[rrsetKey{"child.", dns.TypeDNSKEY}] = append(rrset, env.child.sign(t, rrset, true))
		}, ChainSecure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newChainTestEnv(t)
			tt.arrange(t, env)

			ans := env.child.signedA(t, "www.child.", "192.0.2.1")
			res := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, ans, nil), "u", env.lookup)
			if res.Status != tt.want {
				t.Fatalf("status=%d err=%v, want %d", res.Status, res.Err, tt.want)
			}
		})
	}
}

// TestRFC8078DeleteSignalsRoundTrip pins "CDS 0 0 0 0" and "CDNSKEY 0 3 0 0"
// as ordinary records: the wire form survives unpack → pack unchanged, so a
// client asking for them gets back what the child published.
func TestRFC8078DeleteSignalsRoundTrip(t *testing.T) {
	for _, tt := range []struct{ text, rendered string }{
		{"child. 3600 IN CDS 0 0 0 00", "CDS\t0 0 0 00"},
		{"child. 3600 IN CDNSKEY 0 3 0 AA==", "CDNSKEY\t0 3 0 AA=="},
	} {
		rr, err := dns.New(tt.text)
		if err != nil {
			t.Fatalf("%s: %v", tt.text, err)
		}
		t.Run(dns.TypeToString[dns.RRToType(rr)], func(t *testing.T) {
			sent := makeResponse("child.", dns.RRToType(rr), dns.RcodeSuccess, []dns.RR{rr}, nil)
			if err := sent.Pack(); err != nil {
				t.Fatalf("pack: %v", err)
			}
			got := new(dns.Msg)
			got.Data = bytes.Clone(sent.Data)
			if err := got.Unpack(); err != nil {
				t.Fatalf("unpack: %v", err)
			}
			if err := got.Pack(); err != nil {
				t.Fatalf("re-pack: %v", err)
			}
			if !bytes.Equal(sent.Data, got.Data) {
				t.Fatalf("wire form changed across unpack → pack: %x → %x", sent.Data, got.Data)
			}
			if rendered := got.Answer[0].String(); !strings.HasSuffix(rendered, tt.rendered) {
				t.Errorf("rendered as %q, want it to end with %q", rendered, tt.rendered)
			}
		})
	}
}

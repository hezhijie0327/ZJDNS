package resolver

// RFC 9824 §5.1 CO-side flag propagation: every NXDOMAIN restored from a
// compact answer's NXNAME signal carries QueryResult.CompactRestored so the
// downstream cache honours the CO-bit contract (non-CO clients get NODATA,
// not NXDOMAIN).

import (
	"context"
	"net/netip"
	"testing"
	"time"
	"zjdns/config"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// compactNXNAMEResponse builds a signed compact NODATA (NOERROR, empty
// answer, NSEC carrying the NXNAME bit) — the RFC 9824 §5.1 restore trigger.
func compactNXNAMEResponse(t *testing.T, qname, zone string, validated bool) (*dns.Msg, *dnssecChain) {
	t.Helper()
	zsk, zskPriv := genTestKey(zone, dns.FlagZONE)
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: dnsutil.Fqdn(qname), Class: dns.ClassINET, TTL: 300},
		NextDomain: dnsutil.Fqdn(zone),
		TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
	}
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(qname), Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeNSEC,
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      uint8(dnsutil.Labels(qname)), //nolint:gosec // G115: DNS label count — max 127 fits uint8
		OrigTTL:     nsec.Hdr.TTL,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      zsk.KeyTag(),
		SignerName:  dnsutil.Fqdn(zone),
	}
	_ = sig.Sign(zskPriv, []dns.RR{nsec}, &dns.SignOption{})

	msg := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(qname), dns.TypeA)
	msg.Rcode = dns.RcodeSuccess
	msg.Ns = []dns.RR{nsec, sig}

	chain := &dnssecChain{}
	if validated {
		chain.zoneDNSKEYs = []*dns.DNSKEY{zsk}
	}
	return msg, chain
}

// TestRestoreCompactNXNAME_Validated pins the RFC 9824 §5.1 restoration on
// the recursive path: a cryptographically validated compact NODATA (via the
// production validateNODATAWithNSEC verdict) restores NXDOMAIN and reports
// the restore for the CompactRestored flag.
func TestRestoreCompactNXNAME_Validated(t *testing.T) {
	rr := newTestRecursive()
	resp, chain := compactNXNAMEResponse(t, "nx.example.test.", "example.test.", true)

	validated, proof := rr.validateNODATAWithNSEC(t.Context(), resp, nil, "example.test.", chain, false)
	if !validated {
		t.Fatal("signed compact NODATA must validate against the zone keys")
	}
	if len(proof) == 0 {
		t.Fatal("validated denial must carry the RRSIG-verified proof records")
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("pre-restore rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}

	if !rr.restoreCompactNXNAME(resp, validated, "example.test.") {
		t.Fatal("validated NXNAME signal must restore")
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("post-restore rcode = %s, want NXDOMAIN", dns.RcodeToString[resp.Rcode])
	}
}

// TestRestoreCompactNXNAME_Guards pins both restore gates: an UNvalidated
// NXNAME signal (no cryptographic proof) must not restore, and a validated
// NODATA without the NXNAME bit is an ordinary NODATA.
func TestRestoreCompactNXNAME_Guards(t *testing.T) {
	rr := newTestRecursive()

	// Unvalidated compact NODATA: the NXNAME bit alone is not trusted.
	resp, _ := compactNXNAMEResponse(t, "nx.example.test.", "example.test.", false)
	if rr.restoreCompactNXNAME(resp, false, "example.test.") {
		t.Fatal("unvalidated NXNAME signal must not restore (RFC 9824 §5.1 requires a validated proof)")
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want untouched NOERROR", dns.RcodeToString[resp.Rcode])
	}

	// Validated NODATA without an NXNAME bit: ordinary NODATA, no restore.
	plain := dnsutil.SetQuestion(new(dns.Msg), "nodata.example.test.", dns.TypeA)
	plain.Rcode = dns.RcodeSuccess
	plain.Ns = []dns.RR{&dns.SOA{Hdr: dns.Header{Name: "example.test.", Class: dns.ClassINET, TTL: 900}}}
	if rr.restoreCompactNXNAME(plain, true, "example.test.") {
		t.Fatal("NODATA without the NXNAME bit must not restore")
	}
	if plain.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want untouched NOERROR", dns.RcodeToString[plain.Rcode])
	}
}

// TestQueryUpstream_CompactRestoredFlag pins the forwarding-side flag: an
// upstream compact NODATA is served as NXDOMAIN with CompactRestored=true,
// while ordinary NODATA and a real NXDOMAIN leave the flag false.
func TestQueryUpstream_CompactRestoredFlag(t *testing.T) {
	compactHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		res := nsReply(msg, dns.RcodeSuccess)
		res.Response.Ns = append(res.Response.Ns, &dns.NSEC{
			Hdr:        dns.Header{Name: msg.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
			NextDomain: "example.com.",
			TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
		})
		return res
	}
	plainHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
		return nsReply(msg, dns.RcodeSuccess)
	}
	nxHandler := nsReplyAfter(0, dns.RcodeNameError)

	t.Run("compact NODATA restores NXDOMAIN with the flag", func(t *testing.T) {
		r := newTestResolver(&fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": compactHandler,
		}})
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
		qr := r.Query(t.Context(), Question{Name: "gone.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil {
			t.Fatalf("unexpected error: %v", qr.Err)
		}
		if qr.Rcode != dns.RcodeNameError {
			t.Fatalf("rcode = %s, want restored NXDOMAIN", dns.RcodeToString[qr.Rcode])
		}
		if !qr.CompactRestored {
			t.Fatal("restored NXDOMAIN must carry CompactRestored (RFC 9824 §5.1 CO contract)")
		}
	})

	t.Run("ordinary NODATA leaves the flag false", func(t *testing.T) {
		r := newTestResolver(&fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": plainHandler,
		}})
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
		qr := r.Query(t.Context(), Question{Name: "empty.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil || qr.Rcode != dns.RcodeSuccess {
			t.Fatalf("unexpected result: err=%v rcode=%s", qr.Err, dns.RcodeToString[qr.Rcode])
		}
		if qr.CompactRestored {
			t.Fatal("plain NODATA must not carry CompactRestored")
		}
	})

	t.Run("POSITIVE answer with an NXNAME signal keeps NOERROR (RFC 9824 §5.1 shape gate)", func(t *testing.T) {
		// §5.1 restoration applies to COMPACT NODATA — NOERROR with an EMPTY
		// answer section.  A positive answer carrying an authority NSEC with
		// the NXNAME bit (broken authority mixing records) is not that
		// shape: rewriting it to NXDOMAIN would deny an existing, signed
		// name and negative-cache the denial for the SOA TTL.
		positiveHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
			res := nsReply(msg, dns.RcodeSuccess)
			res.Response.Answer = append(res.Response.Answer, &dns.A{
				Hdr:  dns.Header{Name: msg.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
				Addr: netip.MustParseAddr("192.0.2.55"),
			})
			res.Response.Ns = append(res.Response.Ns, &dns.NSEC{
				Hdr:        dns.Header{Name: msg.Question[0].Header().Name, Class: dns.ClassINET, TTL: 300},
				NextDomain: "example.com.",
				TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME},
			})
			return res
		}
		r := newTestResolver(&fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": positiveHandler,
		}})
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
		qr := r.Query(t.Context(), Question{Name: "exists.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil {
			t.Fatalf("unexpected error: %v", qr.Err)
		}
		if qr.Rcode != dns.RcodeSuccess {
			t.Fatalf("positive answer with an NXNAME signal: rcode = %s, want untouched NOERROR", dns.RcodeToString[qr.Rcode])
		}
		if qr.CompactRestored {
			t.Fatal("a positive answer must not carry CompactRestored")
		}
	})

	t.Run("real NXDOMAIN leaves the flag false", func(t *testing.T) {
		r := newTestResolver(&fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": nxHandler,
		}})
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
		qr := r.Query(t.Context(), Question{Name: "nx.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil || qr.Rcode != dns.RcodeNameError {
			t.Fatalf("unexpected result: err=%v rcode=%s", qr.Err, dns.RcodeToString[qr.Rcode])
		}
		if qr.CompactRestored {
			t.Fatal("a real NXDOMAIN (no restoration) must not carry CompactRestored")
		}
	})
}

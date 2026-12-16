package resolver

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/config"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// mqMergeHandler answers every query the way an RFC 10029 §3.4 server-side
// merge does: the primary A record, a bundled AAAA record and the
// MQTYPE-Response option naming both types.
func mqMergeHandler(_ context.Context, msg *dns.Msg) *transport.Result {
	res := nsReply(msg, dns.RcodeSuccess)
	name := msg.Question[0].Header().Name
	res.Response.Answer = []dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.9")},
		&dns.AAAA{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("2001:db8::9")},
	}
	res.Response.Pseudo = append(res.Response.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}})
	return res
}

// countRRType counts the records of one type in a section.
func countRRType(rrs []dns.RR, qtype uint16) int {
	n := 0
	for _, rr := range rrs {
		if dns.RRToType(rr) == qtype {
			n++
		}
	}
	return n
}

// assertPrimaryOnly fails the test when the answer carries a bundled AAAA or
// lost its A record.
func assertPrimaryOnly(t *testing.T, qr *QueryResult) {
	t.Helper()
	if qr.Err != nil {
		t.Fatalf("query: %v", qr.Err)
	}
	if n := countRRType(qr.Answer, dns.TypeAAAA); n != 0 {
		t.Fatalf("answer carries %d bundled AAAA record(s) — the client asked for A alone (RFC 10029 §3.4)", n)
	}
	if n := countRRType(qr.Answer, dns.TypeA); n != 1 {
		t.Fatalf("answer has %d A record(s), want 1", n)
	}
}

// TestForwardMQType_StripsBundled: the client asked for the primary type
// alone, so bundled records never reach it.  The strip used to sit inside
// the cache-warm gate, and every condition that blocks warming — an
// unvalidated answer (EDE ≠ 0), a skip-cache upstream, a fallback upstream —
// leaked the bundled AAAA into the A answer (found live: an mqtype client in
// front of a signature-stripping upstream answered A with two AAAA records).
func TestForwardMQType_StripsBundled(t *testing.T) {
	const name = "mqtest.example.com."
	mqAAAA := []uint16{dns.TypeAAAA}
	ask := func(r *Resolver, n string) *QueryResult {
		return r.Query(t.Context(), Question{Name: n, Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	}

	t.Run("cacheable", func(t *testing.T) {
		client := &fakeNSClient{handlers: map[string]nsScriptHandler{"10.0.0.1:53": mqMergeHandler}}
		r, _ := newFallbackTestResolver(t, client)
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, MQType: mqAAAA}})
		assertPrimaryOnly(t, ask(r, name))
	})

	t.Run("unvalidated", func(t *testing.T) {
		root := newForwardZone(t, ".")
		signed := newForwardZone(t, "signed.")
		// RRSIGs stripped: forward validation reports an EDE and the answer
		// is served unvalidated (no dnssec_enforce).
		base := makeForwardMock(t, root, signed, true, nil)
		client := &fakeNSClient{handlers: map[string]nsScriptHandler{"223.5.5.5:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			res := base(ctx, msg)
			if dnsutil.Canonical(msg.Question[0].Header().Name) == "www.signed." && len(res.Response.Answer) > 0 {
				res.Response.Answer = append(res.Response.Answer,
					&dns.AAAA{Hdr: dns.Header{Name: "www.signed.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("2001:db8::9")})
				res.Response.Pseudo = append(res.Response.Pseudo, &dns.MQRESPONSE{Types: mqAAAA})
			}
			return res
		}}}
		r := newForwardDNSSECResolver(t, client, root.ksk, []config.UpstreamServer{
			{Address: "223.5.5.5:53", Protocol: config.ProtoUDP, MQType: mqAAAA},
		})
		qr := ask(r, "www.signed.")
		if qr.Err == nil && qr.DNSSECEDE == 0 {
			t.Fatal("harness sanity: want an unvalidated answer (EDE ≠ 0), got a clean one")
		}
		assertPrimaryOnly(t, qr)
	})

	t.Run("skip cache", func(t *testing.T) {
		client := &fakeNSClient{handlers: map[string]nsScriptHandler{"10.0.0.1:53": mqMergeHandler}}
		r, _ := newFallbackTestResolver(t, client)
		r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, MQType: mqAAAA, SkipCache: true}})
		assertPrimaryOnly(t, ask(r, name))
	})

	t.Run("fallback", func(t *testing.T) {
		client := &fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": func(context.Context, *dns.Msg) *transport.Result { return &transport.Result{Error: errFastFailPrimary} },
			"10.0.0.2:53": mqMergeHandler,
		}}
		r, _ := newFallbackTestResolver(t, client)
		r.ConfigureServers([]config.UpstreamServer{
			{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
			{Address: "10.0.0.2:53", Protocol: config.ProtoUDP, Fallback: true, MQType: mqAAAA},
		})
		qr := ask(r, name)
		if !resultHasFallbackEDE(qr) {
			t.Fatalf("harness sanity: the fallback answer was not adopted (err=%v)", qr.Err)
		}
		assertPrimaryOnly(t, qr)
	})
}

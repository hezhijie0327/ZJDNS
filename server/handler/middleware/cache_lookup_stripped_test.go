// RFC 4035 §4.3 DO=0 serve gate for signed cache entries, exercised through
// buildCacheResponse via the CacheLookup chain.
package middleware

import (
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// TestCacheLookup_DO0SignedEntryStripsProofs pins the DO=0 serve behavior on
// a signed cache hit: the entry's raw wire carries the RRSIG (DO=1 queries
// always cache with proofs, the cache key never splits on DO), but a DO=0
// client must not see them (RFC 4035 §4.3) — and the serve path must not
// pay the per-hit Unpack+filter of the RRSIG-heavy wire.
func TestCacheLookup_DO0SignedEntryStripsProofs(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "signed.example.com."
	answer := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")},
		&dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeA},
	}
	cacheCore(t, store).SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, answer, nil, nil, true, dns.RcodeSuccess, cache.EntryMeta{})

	req := testQuery(t)
	req.Question[0].Header().Name = name
	req.UDPSize = 1232 // EDNS client without DO — RFC 3225 §3
	qctx := runCacheLookupQctx(t, store, initQuestion(&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
	}))

	if qctx.Res == nil {
		t.Fatal("signed entry not served")
	}
	if qctx.ResHasDNSSEC {
		t.Fatal("DO=0 client served with ResHasDNSSEC set — every hit pays the per-hit unpack+filter of the signed wire")
	}
	if msg := qctx.Res; msg.Data != nil {
		for _, rr := range func() []dns.RR {
			m := &dns.Msg{Data: msg.Data}
			if err := m.Unpack(); err != nil {
				t.Fatalf("served wire unpacks: %v", err)
			}
			return m.Answer
		}() {
			if dns.RRToType(rr) == dns.TypeRRSIG {
				t.Fatal("DO=0 client served an RRSIG — RFC 4035 §4.3")
			}
		}
	} else {
		for _, rr := range msg.Answer {
			if dns.RRToType(rr) == dns.TypeRRSIG {
				t.Fatal("DO=0 client served an RRSIG — RFC 4035 §4.3")
			}
		}
	}
	// The answer itself survives the strip.
	found := false
	switch {
	case qctx.Res.Data != nil:
		m := &dns.Msg{Data: qctx.Res.Data}
		if err := m.Unpack(); err != nil {
			t.Fatalf("served wire unpacks: %v", err)
		}
		for _, rr := range m.Answer {
			if dns.RRToType(rr) == dns.TypeA {
				found = true
			}
		}
	default:
		for _, rr := range qctx.Res.Answer {
			if dns.RRToType(rr) == dns.TypeA {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("proof strip removed the answer RRset itself")
	}
}

// TestCacheLookup_DO1SignedEntryKeepsProofs is the DO=1 twin: the same entry
// served to a DO=1 client keeps the RRSIG (RFC 4035 §4.3 strips proofs only
// for DO=0 clients).
func TestCacheLookup_DO1SignedEntryKeepsProofs(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "signed.example.com."
	answer := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")},
		&dns.RRSIG{Hdr: dns.Header{Name: name, Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeA},
	}
	cacheCore(t, store).SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, answer, nil, nil, true, dns.RcodeSuccess, cache.EntryMeta{})

	req := testQuery(t)
	req.Question[0].Header().Name = name
	req.UDPSize = 1232
	req.Security = true // DO=1
	qctx := runCacheLookupQctx(t, store, initQuestion(&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
		ClientRequestedDNSSEC: true, // the EDNS middleware's parse output
	}))

	if qctx.Res == nil {
		t.Fatal("signed entry not served")
	}
	if !qctx.ResHasDNSSEC {
		t.Fatal("DO=1 client served a de-proofed wire — RFC 4035 §4.3 keeps proofs for DO=1")
	}
}

// TestCacheLookup_DO0SignedQtypeKeepsProofs pins the RFC 4035 §3.2.1
// exception: a query that itself names a DNSSEC type (DS here) is answered
// with the proofs — never stripped, even for a DO=0 client.
func TestCacheLookup_DO0SignedQtypeKeepsProofs(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "cut.example.com."
	answer := []dns.RR{&dns.DS{
		Hdr:    dns.Header{Name: name, Class: dns.ClassINET, TTL: 300},
		KeyTag: 2371, Algorithm: 13, DigestType: 2,
	}}
	cacheCore(t, store).SetWithMeta(name, dns.TypeDS, dns.ClassINET, nil, answer, nil, nil, true, dns.RcodeSuccess, cache.EntryMeta{})

	req := testQuery(t)
	req.Question = []dns.RR{&dns.DS{Hdr: dns.Header{Name: name, Class: dns.ClassINET}}}
	req.UDPSize = 1232
	qctx := runCacheLookupQctx(t, store, initQuestion(&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeDS, Qclass: dns.ClassINET, Protocol: "udp",
	}))

	if qctx.Res == nil {
		t.Fatal("DS entry not served")
	}
	if !qctx.ResHasDNSSEC {
		t.Fatal("a DNSSEC-type query was served the stripped wire — RFC 4035 §3.2.1 keeps what the query asked for")
	}
}

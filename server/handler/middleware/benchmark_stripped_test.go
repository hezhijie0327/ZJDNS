package middleware

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// seedSignedEntry stores a signed A answer (one A + two RRSIGs — the
// RRSIG-heavy shape a validated forward answer carries) under name.
// BenchmarkDO0SignedServe measures the two DO=0 serve shapes of a signed
// cache hit through the Response middleware: the raw wire (unpack+filter of
// the RRSIG-heavy wire per hit) versus the precomputed proof-stripped twin
// (the direct-wire fast path — the shape the CacheLookup middleware hands
// over when the entry carries a stripped twin).
func BenchmarkDO0SignedServe(b *testing.B) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		b.Fatal(err)
	}
	m := &Response{edns: ednsH}

	name := "signed.example.com."
	req := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	req.ID = 0xBEEF
	req.UDPSize = 1232 // EDNS client without DO — RFC 3225 §3

	pack := func(answer []dns.RR) []byte {
		packed := new(dns.Msg)
		zdnsutil.SetReply(packed, req)
		packed.Answer = answer
		if err := packed.Pack(); err != nil {
			b.Fatal(err)
		}
		return packed.Data
	}
	rawWire := pack([]dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, TTL: 300, Class: dns.ClassINET}, Addr: netip.MustParseAddr("192.0.2.1")},
		&dns.RRSIG{Hdr: dns.Header{Name: name, TTL: 300, Class: dns.ClassINET}, TypeCovered: dns.TypeA},
		&dns.RRSIG{Hdr: dns.Header{Name: name, TTL: 300, Class: dns.ClassINET}, TypeCovered: dns.TypeA},
	})
	strippedWire := pack([]dns.RR{
		&dns.A{Hdr: dns.Header{Name: name, TTL: 300, Class: dns.ClassINET}, Addr: netip.MustParseAddr("192.0.2.1")},
	})

	serve := func(b *testing.B, wire []byte, hasDNSSEC bool) {
		res := new(dns.Msg)
		res.ID = 0x1234 // stale ID from cache Set() time
		next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
			qctx.Res = res
			qctx.ResHasDNSSEC = hasDNSSEC
			return nil
		})
		chain := m.Wrap(next)
		qctx := initQuestion(&handler.QueryContext{Req: req})
		b.ReportAllocs()
		b.ResetTimer()
		for b.Loop() {
			res.Data = wire
			res.Answer = nil
			res.Ns = nil
			res.Extra = nil
			res.Pseudo = nil
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				b.Fatal(err)
			}
		}
	}

	b.Run("unpack-filter-raw", func(b *testing.B) { serve(b, rawWire, true) })
	b.Run("stripped-fast-path", func(b *testing.B) { serve(b, strippedWire, false) })
}

package handler

import (
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// BenchmarkPatchQuestionCase measures the cache-hit question-case patch on a
// real pre-packed entry, at the real per-hit shape: every cache hit builds a
// fresh entry (wire + TTL offsets + shell, all pool-owned), and the serve
// path releases the triple after the response is written — the message
// header goes back to the message pool with Data DETACHED (its Data is the
// entry's pool-owned wire, not message-pool memory; putting it with Data
// attached double-releases the wire and re-reads it after return).
func BenchmarkPatchQuestionCase(b *testing.B) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	store.Set("www.example.com.", dns.TypeA, dns.ClassINET, nil, []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}, nil, nil, false, 0)

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "wWw.ExAmPle.CoM.", dns.TypeA, dns.ClassINET)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		entry, found, _ := store.Get("www.example.com.", dns.TypeA, dns.ClassINET, nil)
		if !found {
			b.Fatal("cache entry not found")
		}
		msg := BuildPrePackedResponse(req, entry, false)
		if msg == nil {
			b.Fatal("nil response")
		}
		msg.Data = nil
		pool.DefaultMessage.Put(msg)
		pool.ReleaseWire(entry.ResponseWire)
		entry.ReleaseOffsets()
		cache.ReleaseEntry(entry)
	}
}

package server

import (
	"net"
	"net/netip"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// oversizedResponse builds a packed response with n A records — large enough
// to exceed the RFC 9715 1400-byte UDP response cap.
func oversizedResponse(b *testing.B, n int) (msg *dns.Msg, wire []byte) {
	b.Helper()
	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF
	msg = new(dns.Msg)
	zdnsutil.SetReply(msg, req)
	msg.RecursionAvailable = true
	for range n {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2.1"),
		})
	}
	if err := msg.Pack(); err != nil {
		b.Fatal(err)
	}
	if len(msg.Data) <= config.DefaultMaxUDPResponseSize {
		b.Fatalf("test wire too small: %d bytes, want > %d", len(msg.Data), config.DefaultMaxUDPResponseSize)
	}
	wire = make([]byte, len(msg.Data))
	copy(wire, msg.Data)
	return msg, wire
}

// BenchmarkServerCacheLookupHit measures the true cache-HIT path through the
// full middleware chain: the entry is seeded directly into the cacheStore
// (no zone rule, no upstream), so the query travels Stats → … → CacheLookup
// → short-circuit.  cmd/zjdns's BenchmarkServerCacheHit cannot measure this
// path: its query name matches a zone rule and Zone (mounted before
// CacheLookup) short-circuits every iteration — the numbers it reports are
// the zone-synthesis path's.
func BenchmarkServerCacheLookupHit(b *testing.B) {
	log.Default.SetLevel(log.Error)
	cfg := &config.ServerConfig{
		Server: config.ServerSettings{
			LogLevel: "error",
			Features: config.FeatureFlags{Cache: config.CacheSettings{}},
		},
	}
	srv, err := New(cfg)
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	defer srv.shutdownServer()

	a := &dns.A{
		Hdr:  dns.Header{Name: "www.benchhit.example.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.7"),
	}
	srv.cacheStore.Set("www.benchhit.example.", dns.TypeA, dns.ClassINET, nil, []dns.RR{a}, nil, nil, false, 0)

	req := dnsutil.SetQuestion(new(dns.Msg), "www.benchhit.example.", dns.TypeA)
	req.RecursionDesired = true
	meta := &edns.RequestMeta{ClientIP: net.IPv4(127, 0, 0, 1), Protocol: "udp"}

	// Warm: first query takes the hit path — a pre-packed hit serves the
	// wire directly (Answer stays empty, Data carries the response).
	if resp := srv.handler.ServeDNS(req, meta); resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Data) < 30 {
		b.Fatalf("setup: expected a cache-hit A answer, got rcode=%d data=%d", resp.Rcode, len(resp.Data))
	} else {
		pool.DefaultMessage.Put(resp)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.SetParallelism(8)
	b.RunParallel(func(pb *testing.PB) {
		clientIP := net.IPv4(127, 0, 0, 1)
		m := &edns.RequestMeta{ClientIP: clientIP, Protocol: "udp"}
		for pb.Next() {
			resp := srv.handler.ServeDNS(req, m)
			if resp == nil {
				b.Fatal("nil response")
			}
			pool.DefaultMessage.Put(resp)
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
}

// BenchmarkUDPTruncateOversized measures the RFC 9715 truncation path on a
// pre-packed cache hit exceeding the 1400-byte cap: truncateWire sets TC and
// drops the RR sections in place — no Unpack/Pack round-trip.
func BenchmarkUDPTruncateOversized(b *testing.B) {
	msg, wire := oversizedResponse(b, 100)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		msg.Data = wire
		msg.Data = zdnsutil.TruncateWire(msg.Data)
	}
}

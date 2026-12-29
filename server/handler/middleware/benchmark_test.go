package middleware

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// BenchmarkResponseServePrePacked measures the Response middleware over a
// pre-packed cache-hit response, comparing the direct-wire fast path (no EDNS
// modification) against the unpack+EDNS+repack path.  The fast path should
// allocate nothing and skip the full RR parse.
func BenchmarkResponseServePrePacked(b *testing.B) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		b.Fatal(err)
	}
	m := &Response{edns: ednsH}

	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed := new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	if err := packed.Pack(); err != nil {
		b.Fatal(err)
	}
	wire := slices.Clone(packed.Data)
	packed.Answer = nil // pre-packed: sections unparsed
	packed.ID = 0x1234  // stale ID from cache Set() time

	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := m.Wrap(next)

	b.Run("direct-wire", func(b *testing.B) {
		qctx := initQuestion(&handler.QueryContext{Req: req})
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			packed.Data = wire
			packed.Answer = nil
			packed.Pseudo = nil
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("opt-append-EDNS", func(b *testing.B) {
		// A bare-EDNS query on a DNSSEC-free cached wire: the response OPT
		// is appended to the wire directly, no unpack (H2 fast path).
		ednsReq := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
		ednsReq.UDPSize = 1232
		qctx := initQuestion(&handler.QueryContext{Req: ednsReq, EDE: &dns.EDE{InfoCode: dns.ExtendedErrorNetworkError}})
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			packed.Data = wire
			packed.Answer = nil
			packed.Pseudo = nil
			if err := chain.ServeDNS(context.Background(), qctx); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkResponseServeLargeWire measures the direct-wire fast path on an
// oversized pre-packed wire (100 A records, ~1.7KB — beyond the RFC 9715
// 1400-byte UDP cap): the fast path is size-independent (ID/RD/AD byte
// patches only).  DNSSEC stripping for DO=0 clients is gated by the
// precomputed qctx.ResHasDNSSEC flag (filled from entry.HasDNSSEC at
// cache-Set time) — there is no per-hit wire scan, so this measures the
// pure serve cost over a large wire.
func BenchmarkResponseServeLargeWire(b *testing.B) {
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		b.Fatal(err)
	}
	m := &Response{edns: ednsH}

	req := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	req.ID = 0xBEEF

	packed := new(dns.Msg)
	zdnsutil.SetReply(packed, req)
	packed.RecursionAvailable = true
	for range 100 {
		packed.Answer = append(packed.Answer, &dns.A{
			Hdr:  dns.Header{Name: "example.com.", TTL: 300, Class: dns.ClassINET},
			Addr: netip.MustParseAddr("192.0.2.1"),
		})
	}
	if err := packed.Pack(); err != nil {
		b.Fatal(err)
	}
	if len(packed.Data) < 1400 {
		b.Fatalf("test wire too small: %d bytes, want > 1400", len(packed.Data))
	}
	wire := slices.Clone(packed.Data)
	packed.Answer = nil
	packed.ID = 0x1234

	next := handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		qctx.Res = packed
		return nil
	})
	chain := m.Wrap(next)

	qctx := initQuestion(&handler.QueryContext{Req: req}) // DO=0, ResHasDNSSEC unset → pure fast path
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		packed.Data = wire
		packed.Answer = nil
		packed.Pseudo = nil
		if err := chain.ServeDNS(context.Background(), qctx); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(len(wire)), "wire-bytes")
}

// BenchmarkACLPermits measures the per-query ACL gate: deny-miss + allow-hit
// scan over small lists (3 networks total) — the E2E load-test configuration.
func BenchmarkACLPermits(b *testing.B) {
	m := NewACL(
		config.ACLList{Nets: []*net.IPNet{mustBenchCIDR(b, "127.0.0.0/8"), mustBenchCIDR(b, "203.0.113.0/24")}},
		config.ACLList{Nets: []*net.IPNet{mustBenchCIDR(b, "198.51.100.0/24")}},
	)
	ip := net.ParseIP("127.0.0.1")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !m.permits(ip, "") {
			b.Fatal("benchmark IP must be permitted")
		}
	}
}

func mustBenchCIDR(b *testing.B, cidr string) *net.IPNet {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		b.Fatalf("bad bench CIDR %q: %v", cidr, err)
	}
	return network
}

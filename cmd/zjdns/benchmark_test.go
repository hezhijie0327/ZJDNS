package main

import (
	"context"
	"net"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func disableLogging() { log.Default.SetLevel(log.Error) }

// ── DNS message-level benchmarks (need server.New) ───────────────────────────

func BenchmarkBuildQueryMessage(b *testing.B) {
	disableLogging()
	cfg := &config.ServerConfig{
		Server: config.ServerSettings{Listeners: []config.ListenerConfig{{Proto: config.ProtoUDP, Port: "5353"}, {Proto: config.ProtoTCP, Port: "5353"}, {Proto: config.ProtoTLS, Port: "853"}}},
	}
	srv, err := server.New(cfg)
	if err != nil {
		b.Fatalf("server.New: %v", err)
	}
	_ = srv
	ednsH, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		b.Fatalf("edns handler: %v", err)
	}
	ecs := &config.ECSOption{Family: 1, SourcePrefix: 24, Address: net.IPv4(192, 0, 2, 1)}
	question := handler.Question{Name: "bench.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	b.ResetTimer()
	for b.Loop() {
		// The ONE production query builder (handler.BuildQueryMsg) — a
		// hand-rolled SetQuestion here measured a path the binary never
		// runs (the builder draws the crypto/rand transaction ID and packs
		// the ECS option; alloc regressions there were invisible).
		msg := handler.BuildQueryMsg(ednsH, question, ecs, true, false)
		if msg == nil {
			b.Fatal("nil query message")
		}
		pool.DefaultMessage.Put(msg)
	}
}

// ── DNS resolution benchmarks (requires network) ─────────────────────────────

func BenchmarkResolveRootServers(b *testing.B) {
	disableLogging()
	if testing.Short() {
		b.Skip("skipping network benchmark in short mode")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := &dns.Client{
		Transport: &dns.Transport{
			Dialer:       &net.Dialer{Timeout: 2 * time.Second},
			ReadTimeout:  2 * time.Second,
			WriteTimeout: 2 * time.Second,
		},
	}
	q := &dns.NS{Hdr: dns.Header{Name: ".", Class: dns.ClassINET}}
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, q.Header().Name, dns.RRToType(q))
	msg.RecursionDesired = false

	rootServers := []string{
		"198.41.0.4:53", "170.247.170.2:53", "192.33.4.12:53",
		"199.7.91.13:53", "192.203.230.10:53",
	}

	b.ResetTimer()
	for b.Loop() {
		for _, ns := range rootServers {
			resp, _, _ := client.Exchange(ctx, msg, "udp", ns)
			if resp != nil {
				break
			}
		}
	}
}

// ── Server QPS benchmarks ────────────────────────────────────────────────────

func buildBenchServer(b *testing.B) *server.Server {
	disableLogging()
	b.Helper()

	cfg := &config.ServerConfig{
		Server: config.ServerSettings{
			LogLevel:  "error",
			Listeners: []config.ListenerConfig{{Proto: config.ProtoUDP, Port: "15353"}, {Proto: config.ProtoTCP, Port: "15353"}, {Proto: config.ProtoTLS, Port: "853"}},
			Features: config.FeatureFlags{
				Cache: config.CacheSettings{},
			},
		},
		Zone: []config.ZoneRule{
			{
				Name: "bench.local",
				Answer: []config.ZoneRecord{
					{Type: dns.TypeA, TTL: 10, Content: "192.0.2.1"},
				},
			},
		},
	}

	srv, err := server.New(cfg)
	if err != nil {
		b.Fatalf("server.New: %v", err)
	}
	return srv
}

func BenchmarkServerProcessQuery(b *testing.B) {
	srv := buildBenchServer(b)

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "bench.local.", dns.TypeA)
	req.RecursionDesired = true

	// Warm up cache.
	for range 100 {
		if resp := srv.ServeDNS(req, &edns.RequestMeta{ClientIP: net.IPv4(127, 0, 0, 1), Protocol: "UDP"}); resp != nil {
			pool.DefaultMessage.Put(resp)
		}
	}

	b.ResetTimer()
	b.SetParallelism(8)
	b.RunParallel(func(pb *testing.PB) {
		clientIP := net.IPv4(127, 0, 0, 1)
		for pb.Next() {
			resp := srv.ServeDNS(req.Copy(), &edns.RequestMeta{ClientIP: clientIP, Protocol: "UDP"})
			if resp != nil {
				pool.DefaultMessage.Put(resp)
			}
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
}

// BenchmarkServerProcessQuery_NoWarmup is the zone-synthesis path without
// a warm-up pass (identical to BenchmarkServerZoneHit's route — the
// bench.local zone rule answers before CacheLookup; the "cold" name was a
// misnomer, the cache never engages).
func BenchmarkServerProcessQuery_NoWarmup(b *testing.B) {
	srv := buildBenchServer(b)

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "bench.local.", dns.TypeA)
	req.RecursionDesired = true

	b.ResetTimer()
	b.SetParallelism(8)
	b.RunParallel(func(pb *testing.PB) {
		clientIP := net.IPv4(127, 0, 0, 1)
		for pb.Next() {
			resp := srv.ServeDNS(req.Copy(), &edns.RequestMeta{ClientIP: clientIP, Protocol: "UDP"})
			if resp != nil {
				pool.DefaultMessage.Put(resp)
			}
		}
	})
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "qps")
}

func BenchmarkServerStartup(b *testing.B) {
	disableLogging()
	cfg := &config.ServerConfig{
		Server: config.ServerSettings{
			LogLevel:  "error",
			Listeners: []config.ListenerConfig{{Proto: config.ProtoTLS, Port: "853"}},
			Features:  config.FeatureFlags{},
		},
	}
	b.ResetTimer()
	for b.Loop() {
		srv, err := server.New(cfg)
		if err != nil {
			b.Fatalf("server.New: %v", err)
		}
		_ = srv
	}
}

// ── Server DNS request through full pipeline (multiple query types) ──────────

func BenchmarkServerDNSRequest_MultipleTypes(b *testing.B) {
	srv := buildBenchServer(b)

	types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX, dns.TypeTXT, dns.TypeNS}
	reqs := make([]*dns.Msg, len(types))
	for i, t := range types {
		reqs[i] = new(dns.Msg)
		dnsutil.SetQuestion(reqs[i], "bench.local.", t)
		reqs[i].RecursionDesired = true
	}

	// Warm cache.
	for range 10 {
		if resp := srv.ServeDNS(reqs[0], &edns.RequestMeta{ClientIP: net.IPv4(127, 0, 0, 1), Protocol: "UDP"}); resp != nil {
			pool.DefaultMessage.Put(resp)
		}
	}

	b.ResetTimer()
	for b.Loop() {
		if resp := srv.ServeDNS(reqs[b.N%len(reqs)].Copy(), &edns.RequestMeta{ClientIP: net.IPv4(127, 0, 0, 1), Protocol: "UDP"}); resp != nil {
			pool.DefaultMessage.Put(resp)
		}
	}
}

// BenchmarkServerZoneHit measures the ZONE-synthesis path: `bench.local.`
// matches a zone rule, Zone mounts BEFORE CacheLookup, so every iteration
// is a zone synthetic — never a cache hit (the name says hit, the path is
// zone; the real cache-hit benchmark is BenchmarkServerCacheLookupHit in
// server/benchmark_test.go, which seeds the store directly and asserts the
// pre-packed Data fast path).
func BenchmarkServerZoneHit(b *testing.B) {
	srv := buildBenchServer(b)

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "bench.local.", dns.TypeA)
	req.RecursionDesired = true

	// Warm the cache: the Zone middleware answers, CacheStore stores it.
	for range 10 {
		if resp := srv.ServeDNS(req, &edns.RequestMeta{ClientIP: net.IPv4(127, 0, 0, 1), Protocol: "UDP"}); resp != nil {
			pool.DefaultMessage.Put(resp)
		}
	}

	b.ResetTimer()
	b.SetParallelism(8)
	b.RunParallel(func(pb *testing.PB) {
		clientIP := net.IPv4(127, 0, 0, 1)
		for pb.Next() {
			resp := srv.ServeDNS(req.Copy(), &edns.RequestMeta{ClientIP: clientIP, IsSecure: false, Protocol: "UDP"})
			if resp == nil {
				b.Fatal("nil response")
			}
			pool.DefaultMessage.Put(resp)
		}
	})
}

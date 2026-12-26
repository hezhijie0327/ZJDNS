package resolver

import (
	"fmt"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/log"

	"codeberg.org/miekg/dns"
)

func BenchmarkShuffleSlice(b *testing.B) {
	s := make([]string, 13)
	for i := range s {
		s[i] = fmt.Sprintf("ns%d.example.com:53", i)
	}
	b.ResetTimer()
	for b.Loop() {
		shuffleSlice(s)
	}
}

// BenchmarkForwardQueryRTT1ms measures the forwarding path's overhead over a
// scripted 1 ms upstream round trip: the total elapsed time minus the RTT is
// the resolver's own per-query cost (fan-out orchestration, EDE capture,
// latch bookkeeping).  It is the response-speed baseline for the forward
// path — b.ReportMetric reports the overhead directly.
func BenchmarkForwardQueryRTT1ms(b *testing.B) {
	log.Default.SetLevel(log.Error)
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": nsReplyAfter(time.Millisecond, dns.RcodeSuccess),
	}}
	r := newTestResolver(client)
	r.ConfigureServers([]config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
	})

	ctx := b.Context()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		qr := r.Query(ctx, Question{Name: "bench.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		if qr.Err != nil {
			b.Fatal(qr.Err)
		}
	}
	b.StopTimer()
	elapsedPerOp := b.Elapsed() / time.Duration(b.N)
	b.ReportMetric(float64(elapsedPerOp-time.Millisecond)/float64(time.Millisecond), "overhead_ms")
}

// BenchmarkLatchCoolingParallel measures the fan-out's latch probe under
// multi-core miss load: every launch calls cooling() once per server, so the
// shared mutex (or its entries==0 fast path) sits on every miss query.
func BenchmarkLatchCoolingParallel(b *testing.B) {
	log.Default.SetLevel(log.Error)
	l := newUpstreamLatch()
	servers := []config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.2:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.3:53", Protocol: config.ProtoUDP},
		{Address: "10.0.0.4:53", Protocol: config.ProtoUDP},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			for i := range servers {
				l.cooling(&servers[i])
			}
		}
	})
}

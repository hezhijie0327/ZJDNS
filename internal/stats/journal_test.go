package stats

import (
	"strings"
	"sync"
	"testing"
	"time"
	"zjdns/config"
)

// sinkJournal pins the journal under the RecordSink alloc measurement —
// keeping the Journal reachable across the AllocsPerRun callback (AUDIT.md
// §3.1: package-level sink, no per-iteration escape).
var sinkJournal *Journal

func TestCountersEveryDimension(t *testing.T) {
	m := NewJournal(10)
	recs := []*RequestRecord{
		{Qname: "a.com.", Result: ResultHit, Protocol: "udp", Rcode: 0, Elapsed: 1 * time.Millisecond},
		{Qname: "b.com.", Result: ResultMiss, Protocol: "tcp", Rcode: 3, Elapsed: 2 * time.Millisecond, DNSSECStatus: "bogus", Poisoned: true},
		{Qname: "c.com.", Result: ResultStale, Protocol: "tls", Rcode: 5, Elapsed: 3 * time.Millisecond},
		{Qname: "d.com.", Result: ResultZone, Protocol: "quic", Rcode: 1, Elapsed: 4 * time.Millisecond},
		{Qname: "e.com.", Result: ResultError, Protocol: "https", Rcode: 2, Elapsed: 5 * time.Millisecond, DNSSECStatus: "secure"},
		{Qname: "f.com.", Result: ResultBlocked, Protocol: "http3", Rcode: 4, Elapsed: 6 * time.Millisecond},
		{Qname: "g.com.", Result: ResultBadcookie, Protocol: "dtls", Rcode: 7, Elapsed: 7 * time.Millisecond, DNSSECStatus: "insecure"},
		{Qname: "h.com.", Result: ResultHit, Protocol: "dnscrypt", Rcode: 0, Elapsed: 8 * time.Millisecond},
		{Qname: "i.com.", Result: ResultMiss, Protocol: "dnscrypt-tcp", Rcode: 3, Elapsed: 9 * time.Millisecond},
		{Qname: "j.com.", Result: ResultHit, Protocol: "tlcp", Rcode: 0, Elapsed: 10 * time.Millisecond},
		{Qname: "k.com.", Result: ResultHit, Protocol: "http-tlcp", Rcode: 0, Elapsed: 11 * time.Millisecond},
		{Qname: "l.com.", Result: ResultHit, Protocol: "dtlcp", Rcode: 0, Elapsed: 12 * time.Millisecond},
		{Qname: "special.test.", Result: ResultSpecial, Protocol: "udp", Rcode: 3, Elapsed: 13 * time.Millisecond},
		{Qname: "bad.com.", Result: ResultRejected, Protocol: "udp", Rcode: 1, Elapsed: 14 * time.Millisecond},
		{Qname: "o.com.", Result: ResultACL, Protocol: "udp", Rcode: 5, Elapsed: 15 * time.Millisecond},
		{Qname: "p.com.", Result: ResultHit, Protocol: "odoh", Rcode: 0, Elapsed: 16 * time.Millisecond},
		{Qname: "q.com.", Result: ResultHit, Protocol: "odoh3", Rcode: 0, Elapsed: 17 * time.Millisecond},
		{Qname: "r.com.", Result: ResultHit, Protocol: "odoh-tlcp", Rcode: 0, Elapsed: 18 * time.Millisecond},
		{Qname: "s.com.", Result: ResultHit, Protocol: "json", Rcode: 0, Elapsed: 19 * time.Millisecond},
		{Qname: "t.com.", Result: ResultHit, Protocol: "json3", Rcode: 0, Elapsed: 20 * time.Millisecond},
		{Qname: "u.com.", Result: ResultHit, Protocol: "json-tlcp", Rcode: 0, Elapsed: 21 * time.Millisecond},
		// Opaque relay records: no qname, no DNS rcode — the "other" rcode
		// bucket — and the relay role's own protocol buckets.
		{Qname: "", Result: ResultRelayed, Protocol: "odoh-relay", Rcode: -1, Elapsed: 22 * time.Millisecond},
		{Qname: "", Result: ResultRelayed, Protocol: "odoh3-relay", Rcode: -1, Elapsed: 23 * time.Millisecond},
		{Qname: "", Result: ResultRelayed, Protocol: "odoh-tlcp-relay", Rcode: -1, Elapsed: 24 * time.Millisecond},
		{Qname: "", Result: ResultRelayed, Protocol: "dnscrypt-relay", Rcode: -1, Elapsed: 25 * time.Millisecond},
		{Qname: "", Result: ResultRelayed, Protocol: "dnscrypt-tcp-relay", Rcode: -1, Elapsed: 26 * time.Millisecond},
	}
	for _, r := range recs {
		m.Record(r)
	}

	s := m.Snapshot(42)
	if s.Entries != 42 {
		t.Fatalf("Entries = %d, want 42", s.Entries)
	}
	if s.Total != 26 {
		t.Fatalf("Total = %d, want 26", s.Total)
	}
	if s.Hits != 11 || s.Misses != 2 || s.Stales != 1 || s.Zones != 1 ||
		s.Errors != 1 || s.Blocked != 1 || s.Badcookie != 1 ||
		s.Special != 1 || s.Rejected != 1 || s.ACL != 1 || s.Relayed != 5 {
		t.Fatalf("result counters wrong: %+v", s)
	}
	if s.UDP != 4 || s.TCP != 1 || s.TLS != 1 || s.QUIC != 1 || s.HTTPS != 1 ||
		s.HTTP3 != 1 || s.DTLS != 1 || s.DNSCrypt != 1 || s.DNSCryptTCP != 1 ||
		s.TLCP != 1 || s.HTTPTLCP != 1 || s.DTLCP != 1 ||
		s.ODoH != 1 || s.ODoH3 != 1 || s.ODoHTLCP != 1 ||
		s.JSON != 1 || s.JSON3 != 1 || s.JSONTLCP != 1 ||
		s.ODoHRelay != 1 || s.ODoH3Relay != 1 || s.ODoHTLCPRelay != 1 || s.DNSCryptRelay != 1 || s.DNSCryptTCPRelay != 1 {
		t.Fatalf("protocol counters wrong: %+v", s)
	}
	if s.Noerror != 11 || s.Formerr != 2 || s.Servfail != 1 || s.NXDomain != 3 ||
		s.Notimp != 1 || s.Refused != 2 || s.Other != 6 {
		t.Fatalf("rcode counters wrong: %+v", s)
	}
	if s.Secure != 1 || s.Insecure != 1 || s.Bogus != 1 {
		t.Fatalf("dnssec counters wrong: %+v", s)
	}
	if s.Poisoned != 1 {
		t.Fatalf("Poisoned = %d, want 1", s.Poisoned)
	}
	if s.TotalElapsedUS != int64((1+2+3+4+5+6+7+8+9+10+11+12+13+14+15+16+17+18+19+20+21+22+23+24+25+26)*1000) {
		t.Fatalf("TotalElapsedUS = %d, want %d", s.TotalElapsedUS, 351000)
	}
	// A record with no qname must not enter the per-RCODE top-N journal.
	for rcode, entries := range s.TopByRcode {
		for _, e := range entries {
			if e.Key == "" {
				t.Errorf("TopByRcode[%d] lists an empty qname (relay record leaked into the journal)", rcode)
			}
		}
	}
}

// TestJournalLatencyHistogram pins the histogram and the elapsed-time
// accumulation: ten sub-millisecond queries land in their exact buckets,
// one multi-second query in the overflow bucket, and avg resolves
// microseconds — the former clock (log.NowUnixNano, refreshed once per
// second) read a 2ms query as 0 ms.
func TestJournalLatencyHistogram(t *testing.T) {
	m := NewJournal(10)
	for range 10 {
		m.Record(&RequestRecord{Qname: "fast.com.", Result: ResultHit, Protocol: "udp", Rcode: 0, Elapsed: 200 * time.Microsecond})
	}
	m.Record(&RequestRecord{Qname: "slow.com.", Result: ResultMiss, Protocol: "udp", Rcode: 0, Elapsed: 2500 * time.Millisecond})

	s := m.Snapshot(0)
	if s.Total != 11 {
		t.Fatalf("Total = %d, want 11", s.Total)
	}
	// 200µs queries: buckets 0 (<=100µs) and 1 (<=250µs).
	if s.Latency[0] != 0 || s.Latency[1] != 10 {
		t.Fatalf("fast bucket counts = %v, want [0 10]", s.Latency[:3])
	}
	// 2.5s > 5s? No — 2500ms = 2,500,000µs lands in the <=2.5s bucket.
	if s.Latency[13] != 1 {
		t.Fatalf("multi-second bucket count = %d, want 1 (bucket <=2500000µs)", s.Latency[13])
	}
	if s.Latency[latencyBucketCount-1] != 0 {
		t.Fatalf("overflow bucket = %d, want 0 (2.5s < 5s)", s.Latency[latencyBucketCount-1])
	}
	// avg = (10·200µs + 2,500,000µs)/11 = 227454.5…µs → 227455µs = 227.455ms.
	if s.TotalElapsedUS != 2000+2500000 {
		t.Fatalf("TotalElapsedUS = %d, want %d", s.TotalElapsedUS, 2502000)
	}

	// Overflow: a 6-second query lands in the last bucket.
	m.Record(&RequestRecord{Qname: "huge.com.", Result: ResultMiss, Protocol: "udp", Rcode: 0, Elapsed: 6 * time.Second})
	s = m.Snapshot(0)
	if s.Latency[latencyBucketCount-1] != 1 {
		t.Fatalf("overflow bucket = %d, want 1 (6s > 5s)", s.Latency[latencyBucketCount-1])
	}
}

// TestJournalRecordAllocs pins the recording path allocation-neutral (the
// pooled RequestRecord is the only per-query allocation, owned by the
// caller): Record itself must not allocate.
func TestJournalRecordAllocs(t *testing.T) {
	j := NewJournal(100)
	r := &RequestRecord{Qname: "example.com.", Result: ResultMiss, Protocol: "udp", Rcode: 3, Elapsed: 1500 * time.Microsecond}
	sinkJournal = j
	// Warm the journal/topk path once so the fixed-key Inc steady state is
	// measured, not the first insertion.
	RecordSink(j, r)
	if avg := testing.AllocsPerRun(100, func() { RecordSink(j, r) }); avg > 0 {
		t.Fatalf("Journal.Record allocates %.1f bytes per call, want 0", avg)
	}
}

// TestResultBucketsCoverMiddlewareClasses pins the result dimension: every
// class the middleware can set (the Result* constants — the single source
// of truth the middleware and resultIndex share) has its own non-Other
// bucket, so the printed result line can always sum to total.
func TestResultBucketsCoverMiddlewareClasses(t *testing.T) {
	classes := []string{
		ResultHit, ResultMiss, ResultStale, ResultZone, ResultAny, ResultACL,
		ResultSpecial, ResultRejected, ResultError, ResultBlocked, ResultBadcookie,
	}
	for _, c := range classes {
		if resultIndex(c) == idxResultOther {
			t.Errorf("result class %q falls into Other — it would be counted but invisible", c)
		}
	}
}

// TestProtocolBucketsCoverInboundLabels pins the protocol dimension against
// the config protocol table: every inbound label the listeners put on
// RequestMeta.Protocol has its own non-Other bucket.
func TestProtocolBucketsCoverInboundLabels(t *testing.T) {
	labels := map[string]bool{}
	for _, p := range config.Protocols() {
		if p.IsListener {
			labels[p.Name] = true
		}
	}
	// Transport-side labels that still arrive on RequestMeta.Protocol: the
	// dnscrypt shared-port TCP demux, the ODoH riders, the JSON API rider
	// and the opaque relay roles (odoh *-relay, dnscrypt-relay / -tcp-relay).
	labels[config.ProtoDNSCryptTCP] = true
	labels[config.ProtoODoH3] = true
	labels[config.ProtoODoHTLCP] = true
	labels[config.ProtoJSON] = true
	labels[config.ProtoJSON3] = true
	labels[config.ProtoJSONTLCP] = true
	labels[config.ProtoODoHRelay] = true
	labels[config.ProtoODoH3Relay] = true
	labels[config.ProtoODoHTLCPRelay] = true
	labels[config.ProtoDNSCryptRelay] = true
	labels[config.ProtoDNSCryptTCPRelay] = true
	for label := range labels {
		if protocolIndex(label) == idxProtoOther {
			t.Errorf("protocol label %q falls into Other — its traffic is counted but invisible", label)
		}
	}
}

// TestFormatRcodeLines_Mnemonics pins the RFC 1035 §4.1.1 labels and the
// shared "other" line for extended RCODEs.
func TestFormatRcodeLines_Mnemonics(t *testing.T) {
	m := NewJournal(10)
	m.Record(&RequestRecord{Qname: "a.com.", Result: ResultMiss, Rcode: 3})
	m.Record(&RequestRecord{Qname: "b.com.", Result: ResultError, Rcode: 2})
	m.Record(&RequestRecord{Qname: "c.com.", Result: ResultError, Rcode: 24})   // fold bucket
	m.Record(&RequestRecord{Qname: "d.com.", Result: ResultError, Rcode: 4095}) // extended

	lines := m.FormatRcodeLines()
	if len(lines) != 3 {
		t.Fatalf("lines = %q, want 3 (servfail, nxdomain, other)", lines)
	}
	// Buckets render in ascending RCODE order.
	if lines[0] != "servfail: b.com.=1" {
		t.Errorf("line[0] = %q, want the servfail mnemonic label", lines[0])
	}
	if lines[1] != "nxdomain: a.com.=1" {
		t.Errorf("line[1] = %q, want the nxdomain mnemonic label", lines[1])
	}
	// Both extended RCODEs fold into bucket 24 (equal counts — topk tie
	// order is not keyed); the shared label is what matters.
	if !strings.HasPrefix(lines[2], "other: ") || !strings.Contains(lines[2], "c.com.=1") || !strings.Contains(lines[2], "d.com.=1") {
		t.Errorf("line[2] = %q, want one shared 'other' line (bucket 24 + extended)", lines[2])
	}
}

// RecordSink is the //go:noinline wrapper pinning Journal.Record's
// allocation behavior (AUDIT.md §3.1: AllocsPerRun measures through a
// non-inlined wrapper with a package-level sink).
//
//go:noinline
func RecordSink(j *Journal, r *RequestRecord) {
	j.Record(r)
	sinkJournal = j
}

func TestJournalTopNAndSkipHits(t *testing.T) {
	m := NewJournal(10)
	// Hits must not enter the journal.
	m.Record(&RequestRecord{Qname: "hit.com.", Result: ResultHit, Rcode: 3})
	// RCODE 3: a=5, b=3, c=2
	for range 5 {
		m.Record(&RequestRecord{Qname: "a.com.", Result: ResultMiss, Rcode: 3})
	}
	for range 3 {
		m.Record(&RequestRecord{Qname: "b.com.", Result: ResultError, Rcode: 3})
	}
	for range 2 {
		m.Record(&RequestRecord{Qname: "c.com.", Result: ResultStale, Rcode: 3})
	}
	// RCODE 5: x=4
	for range 4 {
		m.Record(&RequestRecord{Qname: "x.net.", Result: ResultError, Rcode: 5})
	}

	s := m.Snapshot(0)
	rc3 := s.TopByRcode[3]
	if len(rc3) != 3 {
		t.Fatalf("rcode 3 top len = %d, want 3", len(rc3))
	}
	if rc3[0].Key != "a.com." || rc3[0].Count != 5 {
		t.Fatalf("rcode 3 top[0] = %+v, want {a.com. 5}", rc3[0])
	}
	if rc3[1].Key != "b.com." || rc3[1].Count != 3 {
		t.Fatalf("rcode 3 top[1] = %+v, want {b.com. 3}", rc3[1])
	}
	if _, ok := s.TopByRcode[0]; ok {
		t.Fatal("rcode 0 (hits) must not have journal entries")
	}
	rc5 := s.TopByRcode[5]
	if len(rc5) != 1 || rc5[0].Key != "x.net." || rc5[0].Count != 4 {
		t.Fatalf("rcode 5 top = %+v, want {x.net. 4}", rc5)
	}
}

func TestJournalBoundedCapacity(t *testing.T) {
	m := NewJournal(3)
	// First key dominates; then 10 one-off keys overflow the capacity.
	for range 100 {
		m.Record(&RequestRecord{Qname: "hot.com.", Result: ResultMiss, Rcode: 1})
	}
	for i := range 10 {
		m.Record(&RequestRecord{Qname: string(rune('a'+i)) + ".one.com.", Result: ResultMiss, Rcode: 1})
	}
	s := m.Snapshot(0)
	if got := len(s.TopByRcode[1]); got != 3 {
		t.Fatalf("journal len = %d, want 3 (capacity)", got)
	}
	if s.TopByRcode[1][0].Key != "hot.com." {
		t.Fatalf("top[0] = %s, want hot.com. (high count must survive)", s.TopByRcode[1][0].Key)
	}
}

func TestConcurrentRecord(t *testing.T) {
	m := NewJournal(1000)
	const workers, iters = 8, 1000
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range iters {
				m.Record(&RequestRecord{Qname: "x.com.", Result: ResultMiss, Protocol: "udp", Rcode: 3, Elapsed: time.Millisecond})
			}
		})
	}
	wg.Wait()
	s := m.Snapshot(0)
	if s.Total != workers*iters {
		t.Fatalf("Total = %d, want %d", s.Total, workers*iters)
	}
	if s.Misses != workers*iters {
		t.Fatalf("Misses = %d, want %d", s.Misses, workers*iters)
	}
	if s.TopByRcode[3][0].Count != workers*iters {
		t.Fatalf("journal count = %d, want %d", s.TopByRcode[3][0].Count, workers*iters)
	}
}

func BenchmarkRecord(b *testing.B) {
	m := NewJournal(1000)
	r := &RequestRecord{Qname: "example.com.", Result: ResultMiss, Protocol: "udp", Rcode: 3, Elapsed: 42 * time.Millisecond}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			m.Record(r)
		}
	})
}

func BenchmarkSnapshot(b *testing.B) {
	m := NewJournal(1000)
	for range 100 {
		m.Record(&RequestRecord{Qname: "example.com.", Result: ResultMiss, Protocol: "udp", Rcode: 3})
	}
	b.ReportAllocs()
	for range b.N {
		m.Snapshot(0)
	}
}

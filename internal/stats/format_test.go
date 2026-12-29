package stats

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestFormatUS pins the single unit formatter: µs below 1000, milliseconds
// with up to three decimals and trailing zeros trimmed below one million,
// seconds above.
func TestFormatUS(t *testing.T) {
	cases := []struct {
		us   int64
		want string
	}{
		{0, "0us"},
		{250, "250us"},
		{999, "999us"},
		{1000, "1ms"},
		{1500, "1.5ms"},
		{1250, "1.25ms"},
		{227455, "227.455ms"},
		{1_000_000, "1s"},
		{2_500_000, "2.5s"},
	}
	for _, c := range cases {
		if got := formatUS(c.us); got != c.want {
			t.Errorf("formatUS(%d) = %q, want %q", c.us, got, c.want)
		}
	}
}

// TestFormatUptime pins the adaptive uptime unit carry: day/hour/minute/second
// components, zero components omitted.
func TestFormatUptime(t *testing.T) {
	cases := []struct {
		secs int64
		want string
	}{
		{0, "0s"},
		{-5, "0s"},
		{59, "59s"},
		{60, "1m"},
		{132, "2m12s"},
		{3600, "1h"},
		{3661, "1h1m1s"},
		{86400, "1d"},
		{90061, "1d1h1m1s"},
		{2 * 86400, "2d"},
	}
	for _, c := range cases {
		if got := formatUptime(c.secs); got != c.want {
			t.Errorf("formatUptime(%d) = %q, want %q", c.secs, got, c.want)
		}
	}
}

// TestPercentileBound pins the honest-resolution percentile: the upper
// bound of the bucket whose cumulative count first reaches the rank, ">5s"
// in the overflow bucket.
func TestPercentileBound(t *testing.T) {
	var hist [latencyBucketCount]int64
	// 10 queries at 200µs (bucket 1, bound 250) + 1 at 2.5s (bucket 13).
	for range 10 {
		hist[latencyBucket(200)]++
	}
	hist[latencyBucket(2_500_000)]++

	if us, overflow := percentileBound(&hist, 11, 50); overflow || us != 250 {
		t.Errorf("p50 = (%d,%t), want the 250µs bound", us, overflow)
	}
	// p99 of 11 samples: rank 11 — the first bucket whose cumsum reaches 11
	// is the 2.5s bucket.
	if us, overflow := percentileBound(&hist, 11, 99); overflow || us != 2_500_000 {
		t.Errorf("p99 = (%d,%t), want the 2.5s bound", us, overflow)
	}
	// All queries past 5s: the rank lands in the overflow bucket — no upper
	// bound exists.
	var overflowHist [latencyBucketCount]int64
	overflowHist[latencyBucketCount-1] = 3
	if _, overflow := percentileBound(&overflowHist, 3, 50); !overflow {
		t.Error("overflow-rank p50 must report the >5s overflow bound")
	}
	if us, overflow := percentileBound(&hist, 0, 50); overflow || us != 0 {
		t.Errorf("empty histogram = (%d,%t), want no bound", us, overflow)
	}
}

// TestFormatLines_SumToTotal pins the render invariant: the result-class
// line and the protocol line each sum to total by construction — an unknown
// class/label is counted and visible (Other), never invisible.
func TestFormatLines_SumToTotal(t *testing.T) {
	m := NewJournal(100)
	// One record per result class (Result* constants) + one unknown class.
	classes := []string{
		ResultHit, ResultMiss, ResultStale, ResultZone, ResultAny, ResultACL,
		ResultSpecial, ResultRejected, ResultError, ResultBlocked, ResultBadcookie,
		ResultRelayed,
		"mystery-class",
	}
	protocols := []string{
		"udp", "tcp", "tls", "quic", "https", "http3", "dtls",
		"dnscrypt", "dnscrypt-tcp", "dnscrypt-relay", "dnscrypt-tcp-relay",
		"tlcp", "http-tlcp", "dtlcp", "odoh", "odoh3", "odoh-tlcp",
		"odoh-relay", "odoh3-relay", "odoh-tlcp-relay",
		"json", "json3", "json-tlcp",
		"mystery-proto",
	}
	for i, c := range classes {
		m.Record(&RequestRecord{Qname: "r.com.", Result: c, Protocol: protocols[i%len(protocols)], Rcode: 3, Elapsed: 100 * time.Microsecond})
	}
	// A second record per class lands on the remaining protocols.
	for i, c := range classes {
		m.Record(&RequestRecord{Qname: "r.com.", Result: c, Protocol: protocols[(i+12)%len(protocols)], Rcode: 3, Elapsed: 100 * time.Microsecond})
	}

	snapTotal := m.Snapshot(0).Total
	lines := m.FormatLines(0)
	if len(lines) < 4 {
		t.Fatalf("FormatLines = %q, want at least 4 lines", lines)
	}

	parseCounts := func(line string) int64 {
		var sum int64
		for tok := range strings.FieldsSeq(line) {
			_, after, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			val := after
			if paren := strings.IndexByte(val, '('); paren >= 0 {
				val = val[:paren]
			}
			n, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				continue // entries=… / avg=… / uptime=… tokens
			}
			sum += n
		}
		return sum
	}

	var resultLine, protoLine string
	for _, line := range lines {
		if strings.Contains(line, ResultHit+"=") && !strings.Contains(line, "odoh=") {
			resultLine = line
		}
		if strings.Contains(line, "odoh=") {
			protoLine = line
		}
	}
	if resultLine == "" || protoLine == "" {
		t.Fatalf("missing result/protocol lines in %q", lines)
	}
	if sum := parseCounts(resultLine); sum != snapTotal {
		t.Errorf("result line sums to %d, want total %d: %s", sum, snapTotal, resultLine)
	}
	if sum := parseCounts(protoLine); sum != snapTotal {
		t.Errorf("protocol line sums to %d, want total %d: %s", sum, snapTotal, protoLine)
	}
	// The unknown class/label land in the rendered Other bucket — counted
	// and visible, never invisible.
	if !strings.Contains(resultLine, "other=2") {
		t.Errorf("unknown result class must render in the Other bucket: %s", resultLine)
	}
	if !strings.Contains(protoLine, "other=1") {
		t.Errorf("unknown protocol label must render in the Other bucket: %s", protoLine)
	}
}

// TestFormatLines_LatencySummary pins the latency summary fields: avg exact
// in the µs unit family, p50/p99 as bucket bounds, uptime since NewJournal.
func TestFormatLines_LatencySummary(t *testing.T) {
	m := NewJournal(100)
	for range 10 {
		m.Record(&RequestRecord{Qname: "r.com.", Result: ResultHit, Protocol: "udp", Rcode: 0, Elapsed: 200 * time.Microsecond})
	}
	m.Record(&RequestRecord{Qname: "r.com.", Result: ResultMiss, Protocol: "udp", Rcode: 0, Elapsed: 2500 * time.Millisecond})

	line := m.FormatLines(0)[0]
	for _, want := range []string{"total=11", "avg=", "p50<=250us", "p99<=2.5s", "uptime="} {
		if !strings.Contains(line, want) {
			t.Errorf("first line %q missing %q", line, want)
		}
	}
	if !strings.Contains(line, "avg=227.455ms") {
		t.Errorf("first line %q: avg must be exact in the µs unit family", line)
	}
}

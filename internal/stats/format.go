package stats

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"zjdns/internal/topk"
)

// statsMetric is a single (name, count, percentage) entry for the stats TXT
// output.  Zero-count entries are omitted by formatStatsLine.
type statsMetric struct {
	name  string
	count int64
	pct   float64
}

// rcodeMnemonics are the RFC 1035 §4.1.1 RCODE mnemonics for the standard
// codes 0-5, lowercase for the stats output; everything beyond refused
// renders as "other".
var rcodeMnemonics = [6]string{"noerror", "formerr", "servfail", "nxdomain", "notimp", "refused"}

// rcodeMnemonic maps a journal RCODE bucket to its stats label.
func rcodeMnemonic(rcode int) string {
	if rcode >= 0 && rcode < len(rcodeMnemonics) {
		return rcodeMnemonics[rcode]
	}
	return "other"
}

// FormatLines returns aggregated query statistics as formatted TXT records:
// the totals with a latency summary, result classes, rcodes, transport
// protocols, and DNSSEC validation classes, zero-count entries omitted.
// The result and protocol lines each sum to total by construction (Other
// included).  The DNSSEC line covers only the results that reached
// resolution: secure = locally validated, bogus = a DNSSEC validation
// verdict (dnssec.ValidationEDE), insecure = no verdict — a provably
// unsigned delegation, or none reached (validation disabled, not
// applicable, out of budget).  entryCount (the cache's entry count) is
// passed through by the caller.
func (m *Journal) FormatLines(entryCount int64) []string {
	snap := m.Snapshot(entryCount)
	total := snap.Total

	// Percentages relative to total (DNSSEC rows relative to the DNSSEC
	// classes — every resolved miss plus the errors carrying a verdict).
	pct := func(v int64) float64 {
		if total == 0 {
			return 0
		}
		return float64(v) / float64(total) * 100
	}

	// Latency summary: avg exact in the histogram's microsecond unit; the
	// percentiles as the upper bound of the bucket whose cumulative count
	// first reaches the rank — the bound is the honest resolution, no
	// interpolation.
	avgUS := int64(0)
	if total > 0 {
		avgUS = int64(math.Round(float64(snap.TotalElapsedUS) / float64(total)))
	}
	p50US, p50Overflow := percentileBound(&snap.Latency, total, 50)
	p99US, p99Overflow := percentileBound(&snap.Latency, total, 99)
	dnssecTotal := snap.Secure + snap.Insecure + snap.Bogus
	var dnssecR, dnssecIR, dnssecBR float64
	if dnssecTotal > 0 {
		dt := float64(dnssecTotal)
		dnssecR = float64(snap.Secure) / dt * 100
		dnssecIR = float64(snap.Insecure) / dt * 100
		dnssecBR = float64(snap.Bogus) / dt * 100
	}

	out := make([]string, 0, 7)
	out = append(out, fmt.Sprintf("entries=%d total=%d avg=%s p50<=%s p99<=%s uptime=%s",
		snap.Entries, total, formatUS(avgUS),
		percentileLabel(p50US, p50Overflow), percentileLabel(p99US, p99Overflow),
		formatUptime(int64(snap.Uptime/time.Second))))

	// Results — omit zero-count entries.  Every class plus "other" renders,
	// so the line always sums to total.
	if s := formatStatsLine(
		statsMetric{ResultHit, snap.Hits, pct(snap.Hits)}, statsMetric{ResultMiss, snap.Misses, pct(snap.Misses)},
		statsMetric{ResultStale, snap.Stales, pct(snap.Stales)}, statsMetric{ResultZone, snap.Zones, pct(snap.Zones)},
		statsMetric{ResultAny, snap.Any, pct(snap.Any)}, statsMetric{ResultACL, snap.ACL, pct(snap.ACL)},
		statsMetric{ResultSpecial, snap.Special, pct(snap.Special)}, statsMetric{ResultRejected, snap.Rejected, pct(snap.Rejected)},
		statsMetric{ResultBlocked, snap.Blocked, pct(snap.Blocked)}, statsMetric{ResultBadcookie, snap.Badcookie, pct(snap.Badcookie)},
		statsMetric{ResultRelayed, snap.Relayed, pct(snap.Relayed)}, statsMetric{ResultError, snap.Errors, pct(snap.Errors)},
		statsMetric{"other", snap.OtherResult, pct(snap.OtherResult)},
	); s != "" {
		out = append(out, s)
	}

	// Rcodes — RFC 1035 §4.1.1 mnemonics; the fold bucket renders as
	// "other".
	if s := formatStatsLine(
		statsMetric{"noerror", snap.Noerror, pct(snap.Noerror)}, statsMetric{"formerr", snap.Formerr, pct(snap.Formerr)},
		statsMetric{"servfail", snap.Servfail, pct(snap.Servfail)}, statsMetric{"nxdomain", snap.NXDomain, pct(snap.NXDomain)},
		statsMetric{"notimp", snap.Notimp, pct(snap.Notimp)}, statsMetric{"refused", snap.Refused, pct(snap.Refused)},
		statsMetric{"other", snap.Other, pct(snap.Other)},
	); s != "" {
		out = append(out, s)
	}

	// Transport protocols — "other" renders too, so the line always sums to
	// total.
	if s := formatStatsLine(
		statsMetric{"udp", snap.UDP, pct(snap.UDP)}, statsMetric{"tcp", snap.TCP, pct(snap.TCP)},
		statsMetric{"tls", snap.TLS, pct(snap.TLS)}, statsMetric{"quic", snap.QUIC, pct(snap.QUIC)},
		statsMetric{"https", snap.HTTPS, pct(snap.HTTPS)}, statsMetric{"http3", snap.HTTP3, pct(snap.HTTP3)},
		statsMetric{"dtls", snap.DTLS, pct(snap.DTLS)}, statsMetric{"dnscrypt", snap.DNSCrypt, pct(snap.DNSCrypt)},
		statsMetric{"dnscrypt-tcp", snap.DNSCryptTCP, pct(snap.DNSCryptTCP)},
		statsMetric{"dnscrypt-relay", snap.DNSCryptRelay, pct(snap.DNSCryptRelay)},
		statsMetric{"dnscrypt-tcp-relay", snap.DNSCryptTCPRelay, pct(snap.DNSCryptTCPRelay)},
		statsMetric{"tlcp", snap.TLCP, pct(snap.TLCP)},
		statsMetric{"http-tlcp", snap.HTTPTLCP, pct(snap.HTTPTLCP)}, statsMetric{"dtlcp", snap.DTLCP, pct(snap.DTLCP)},
		statsMetric{"odoh", snap.ODoH, pct(snap.ODoH)}, statsMetric{"odoh3", snap.ODoH3, pct(snap.ODoH3)},
		statsMetric{"odoh-tlcp", snap.ODoHTLCP, pct(snap.ODoHTLCP)}, statsMetric{"odoh-relay", snap.ODoHRelay, pct(snap.ODoHRelay)},
		statsMetric{"odoh3-relay", snap.ODoH3Relay, pct(snap.ODoH3Relay)}, statsMetric{"odoh-tlcp-relay", snap.ODoHTLCPRelay, pct(snap.ODoHTLCPRelay)},
		statsMetric{"json", snap.JSON, pct(snap.JSON)},
		statsMetric{"json3", snap.JSON3, pct(snap.JSON3)}, statsMetric{"json-tlcp", snap.JSONTLCP, pct(snap.JSONTLCP)},
		statsMetric{"other", snap.OtherProto, pct(snap.OtherProto)},
	); s != "" {
		out = append(out, s)
	}

	// DNSSEC — percentages relative to the DNSSEC classes (see FormatLines).
	if s := formatStatsLine(
		statsMetric{"secure", snap.Secure, dnssecR}, statsMetric{"insecure", snap.Insecure, dnssecIR},
		statsMetric{"bogus", snap.Bogus, dnssecBR},
	); s != "" {
		out = append(out, s)
	}

	// Poisoned stands alone — it is orthogonal to DNSSEC status, so mixing
	// it into the DNSSEC line would break that line's 100% invariant.
	if s := formatStatsLine(statsMetric{"poisoned", snap.Poisoned, pct(snap.Poisoned)}); s != "" {
		out = append(out, s)
	}

	return out
}

// percentileBound returns the upper bound (in microseconds) of the
// histogram bucket whose cumulative count first reaches the percentile
// rank, and whether that bucket is the overflow (no upper bound — ">5s").
// The bound is the honest resolution of a histogram: no interpolation.
func percentileBound(hist *[latencyBucketCount]int64, total, pct int64) (us int64, overflow bool) {
	if total <= 0 {
		return 0, false
	}
	rank := (pct*total + 99) / 100 // ceil(pct/100 · total)
	cum := int64(0)
	for i, count := range hist {
		cum += count
		if cum >= rank {
			if i >= len(latencyBucketBounds) {
				return 0, true
			}
			return latencyBucketBounds[i], false
		}
	}
	// Snapshot reads are not atomic against writers — the histogram sum can
	// trail total by in-flight queries; the overflow bound is the best
	// remaining answer.
	return 0, true
}

// percentileLabel renders the percentile bound value: ">5s" when the rank
// lands in the overflow bucket.
func percentileLabel(us int64, overflow bool) string {
	if overflow {
		return ">5s"
	}
	return formatUS(us)
}

// formatUS renders a microsecond count for the stats output: microseconds
// below 1000 ("250us"), milliseconds with up to three decimals and trailing
// zeros trimmed ("1.5ms") below one million, seconds above ("2s").
func formatUS(us int64) string {
	switch {
	case us < 1000:
		return strconv.FormatInt(us, 10) + "us"
	case us < 1_000_000:
		return trimFractionZeros(strconv.FormatFloat(float64(us)/1000, 'f', 3, 64)) + "ms"
	default:
		return trimFractionZeros(strconv.FormatFloat(float64(us)/1_000_000, 'f', 3, 64)) + "s"
	}
}

// formatUptime renders a second count with day/hour/minute/second carries:
// zero components are omitted ("132s", "2m12s", "1h1m1s", "1d2h3m4s").
func formatUptime(secs int64) string {
	if secs <= 0 {
		return "0s"
	}
	days := secs / 86400
	secs %= 86400
	hours := secs / 3600
	secs %= 3600
	mins := secs / 60
	secs %= 60
	var b strings.Builder
	for _, unit := range [...]struct {
		suffix string
		value  int64
	}{
		{"d", days}, {"h", hours}, {"m", mins}, {"s", secs},
	} {
		if unit.value != 0 {
			b.WriteString(strconv.FormatInt(unit.value, 10))
			b.WriteString(unit.suffix)
		}
	}
	return b.String()
}

// trimFractionZeros strips trailing zeros (and a dangling decimal point)
// from a fixed-decimal formatted number: "1.500" → "1.5", "2.000" → "2".
// The dot guard keeps pure integers intact ("100" stays "100").
func trimFractionZeros(s string) string {
	if strings.IndexByte(s, '.') >= 0 {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	return s
}

// FormatRcodeLines returns the per-RCODE top-N domain journal lines — the
// highest-count domain names per RCODE, for debugging which domains produce
// the most NXDOMAIN/SERVFAIL etc.  Each line is labelled with the RCODE's
// RFC 1035 §4.1.1 mnemonic; buckets 6-24 (extended RCODEs and the fold
// bucket) share one "other" line.  Served by the zjdns.stats.rcode CHAOS
// query, separate from the aggregated FormatLines output.
func (m *Journal) FormatRcodeLines() []string {
	snap := m.Snapshot(0)
	var out []string
	var other strings.Builder
	started := false
	for _, rcode := range sortedRcodes(snap.TopByRcode) {
		label := rcodeMnemonic(rcode)
		if label == "other" {
			// Extended RCODEs share one line — the mnemonic, not the bucket
			// number, is the reader-facing label.
			if !started {
				other.WriteString("other:")
				started = true
			}
			for _, e := range snap.TopByRcode[rcode] {
				fmt.Fprintf(&other, " %s=%d", e.Key, e.Count)
			}
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s:", label)
		for _, e := range snap.TopByRcode[rcode] {
			fmt.Fprintf(&b, " %s=%d", e.Key, e.Count)
		}
		out = append(out, b.String())
	}
	if started {
		out = append(out, other.String())
	}
	return out
}

// sortedRcodes returns the journal RCODE keys in ascending order so repeated
// output is stable.
func sortedRcodes(byRcode map[int][]topk.Entry[string]) []int {
	rcodes := make([]int, 0, len(byRcode))
	for rc := range byRcode {
		rcodes = append(rcodes, rc)
	}
	slices.Sort(rcodes)
	return rcodes
}

// formatStatsLine renders a partitioned stats line: zero-count entries are
// skipped, nonzero entries appear as "name=count(pct%)".
func formatStatsLine(metrics ...statsMetric) string {
	n := 0
	for _, m := range metrics {
		if m.count != 0 {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n * 40)
	for _, m := range metrics {
		if m.count == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%d(%.1f%%)", m.name, m.count, m.pct)
	}
	return b.String()
}

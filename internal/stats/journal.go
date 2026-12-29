// Package stats provides the in-memory query statistics: pooled request
// records, atomic counters for aggregated query metrics, and a per-RCODE
// top-N domain journal for debugging.
//
// Record is a nanosecond-scale pure-memory operation (no disk, no locks on
// the counter path); Snapshot reads are equally lock-free apart from the
// per-RCODE journal. Data is intentionally not persisted — counters reset on
// restart.
package stats

import (
	"sync/atomic"
	"time"
	"zjdns/internal/topk"
)

// StatsResult is a best-effort snapshot of all counters and the per-RCODE
// top-N journal.
type StatsResult struct {
	Entries int64

	// Result dimension — every bucket, OtherResult included, sums to Total
	// by construction (each Record lands in exactly one).
	Total, Hits, Misses, Stales, Zones, Errors, Blocked, Badcookie int64
	Any, ACL, Special, Rejected, Relayed, OtherResult              int64

	// Protocol dimension — likewise sums to Total, OtherProto included.
	UDP, TCP, TLS, QUIC, HTTPS, HTTP3, DTLS, DNSCrypt, DNSCryptTCP int64
	DNSCryptRelay, DNSCryptTCPRelay                                int64
	TLCP, HTTPTLCP, DTLCP, ODoH, ODoH3, ODoHTLCP                   int64
	ODoHRelay, ODoH3Relay, ODoHTLCPRelay                           int64
	JSON, JSON3, JSONTLCP, OtherProto                              int64

	// RCODE dimension: RFC 1035 §4.1.1 mnemonics 0-5 keep their own slots,
	// everything else folds into Other.
	Noerror, Formerr, Servfail, NXDomain, Notimp, Refused, Other int64

	Secure, Insecure, Bogus, Poisoned int64

	// TotalElapsedUS is the sum of per-query elapsed times in microseconds.
	TotalElapsedUS int64

	// Latency is the elapsed-time histogram: bucket i counts queries with
	// elapsed <= latencyBucketBounds[i] microseconds; the last bucket is
	// the overflow (> 5 s).
	Latency [latencyBucketCount]int64

	// Uptime is the time since the Journal was created.
	Uptime time.Duration

	// TopByRcode lists the highest-count domain names per RCODE, ordered by
	// count descending. Present only for RCODEs that saw non-hit queries.
	TopByRcode map[int][]topk.Entry[string]
}

// counters holds every aggregation dimension of the query stats.
//
// Dimensions are packed into combo-indexed counter arrays instead of one
// atomic.Int64 per metric: Record adds once per combo array, so a query pays
// four atomic adds (elapsed + histogram bucket + result×protocol +
// rcode×dnssec×poisoned) instead of ten — total was the single most
// contended line under load — and concurrent protocols land on different
// cache lines instead of false-sharing adjacent fields.  Snapshot decodes
// each nonzero combo slot back into its per-dimension metrics, so the public
// StatsResult shape is unchanged.  A single packed 64-bit word per query is
// NOT possible: counts accumulated in bit-fields carry across dimension
// boundaries, corrupting the per-dimension totals.
//
// Every dimension array is additionally SHARDED (counterShards): under
// multi-core load every hot-query goroutine adds to the same combo slot
// (all cache hits land in the hit×udp slot), so that one line serialises
// the whole server — the shard pick spreads the adds across cache lines
// while Snapshot sums them back (the pick only trades contention, never
// accuracy: every add lands in exactly one shard).
// rcodeJournal tracks per-RCODE domain counts. Each RCODE owns a bounded
// topk.Map so the memory footprint stays bounded while the highest-count
// domains survive eviction.
//
// All buckets are pre-created at construction and the map is never written
// again — record() is a lock-free map read plus the sharded topk.Inc (the
// per-query stats path must not serialise on a journal-wide mutex).
type rcodeJournal struct {
	byRcode map[int]*topk.Map[string]
}

// counters holds every aggregation dimension of the query stats as
// SHARDED counter arrays: under multi-core load every hot-query goroutine
// adds to the same combo slot (all cache hits land in the hit×udp slot),
// so that one line serialises the whole server — the shard pick spreads
// the adds across cache lines while Snapshot sums them back (the pick
// only trades contention, never accuracy: every add lands in exactly one
// shard).
type counters struct {
	resultProto       [cntShards][resultCount * protoCount]atomic.Int64
	rcodeDnssecPoison [cntShards][rcodeCount * dnssecCount * poisonCount]atomic.Int64
	totalElapsedUS    [cntShards]atomic.Int64
	latency           [cntShards][latencyBucketCount]atomic.Int64
}

// Journal combines the atomic counters and the per-RCODE journal. It is the
// single entry point for the cache package's stats hot path.
type Journal struct {
	cnt     counters
	journal *rcodeJournal
	created time.Time // uptime anchor (FormatLines' uptime= field)
}

// cntShards is the counter shard count: each combo slot's adds spread over
// this many cache lines; a power of two so the pick is a mask. Shards
// beyond the core count buy nothing, and Snapshot walks every slot of
// every shard.
const cntShards = 16

// Result classes — the outcome classification the middleware sets on
// qctx.Result and resultIndex maps to its bucket.  One source of truth:
// the middleware references these constants, so an unregistered class is
// a compile error, never an invisible bucket.
const (
	ResultHit       = "hit"
	ResultMiss      = "miss"
	ResultStale     = "stale"
	ResultZone      = "zone"
	ResultAny       = "any"
	ResultACL       = "acl"
	ResultSpecial   = "special"
	ResultRejected  = "rejected"
	ResultError     = "error"
	ResultBlocked   = "blocked"
	ResultBadcookie = "badcookie"
	// ResultRelayed is an opaque relay-role exchange answered by a relay
	// (ODoH relay, anonymized DNSCrypt relay) — the pipeline never resolved
	// it, so no qname or DNS rcode exists (the record carries Rcode -1 and
	// lands in the rcode "other" bucket).
	ResultRelayed = "relayed"
)

// latencyBucketCount is the histogram size: the bounded buckets plus the
// overflow bucket (> 5 s).
const latencyBucketCount = 16

// maxRcodeBucket is the fold-in bucket for all extended RCODEs (24..4095,
// e.g. bits carried by the OPT record).  Bounding the bucket space keeps the
// journal immune to attacker-influenced RCODE diversity.
const maxRcodeBucket = 24

// Result dimension indices.  "any" (RFC 8482), "acl" (REFUSED by access
// control), "special" (RFC 6761/6303 registry answers) and "rejected"
// (client-error rejections) are explicit slots so every query is counted in
// exactly one result bucket — an unknown class falls into Other and stays
// visible in the output.
const (
	idxResultHit = iota
	idxResultMiss
	idxResultStale
	idxResultZone
	idxResultAny
	idxResultACL
	idxResultSpecial
	idxResultRejected
	idxResultError
	idxResultBlocked
	idxResultBadcookie
	idxResultRelayed
	idxResultOther
)

const (
	idxProtoUDP = iota
	idxProtoTCP
	idxProtoTLS
	idxProtoQUIC
	idxProtoHTTPS
	idxProtoHTTP3
	idxProtoDTLS
	idxProtoDNSCrypt
	idxProtoDNSCryptTCP
	idxProtoTLCP
	idxProtoHTTPTLCP
	idxProtoDTLCP
	idxProtoODoH
	idxProtoODoH3
	idxProtoODoHTLCP
	idxProtoODoHRelay
	idxProtoODoH3Relay
	idxProtoODoHTLCPRelay
	idxProtoDNSCryptRelay
	idxProtoDNSCryptTCPRelay
	idxProtoJSON
	idxProtoJSON3
	idxProtoJSONTLCP
	idxProtoOther
)

// Rcode dimension: standard RCODEs 0-5 keep their own slots (mirroring the
// former rcodeJournal bucketing), everything else shares one.
const (
	idxRcodeOther = 6
	rcodeCount    = idxRcodeOther + 1
)

const (
	idxDNSSECNone = iota
	idxDNSSECSecure
	idxDNSSECInsecure
	idxDNSSECBogus
)

const (
	resultCount = idxResultOther + 1
	protoCount  = idxProtoOther + 1
	dnssecCount = idxDNSSECBogus + 1
	poisonCount = 2
)

// latencyBucketBounds are the histogram upper bounds in microseconds; the
// implied sixteenth bucket is the overflow (> 5 s).  The literal is
// length-checked against latencyBucketCount-1 at compile time.
var latencyBucketBounds = [latencyBucketCount - 1]int64{100, 250, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000, 250000, 500000, 1000000, 2500000, 5000000}

// latencyBucket indexes an elapsed-microseconds value into the histogram.
func latencyBucket(us int64) int {
	for i, bound := range latencyBucketBounds {
		if us <= bound {
			return i
		}
	}
	return len(latencyBucketBounds) // overflow
}

// rcodeBucket folds an extended RCODE into the bounded bucket space: the
// standard RCODEs 0-23 keep their own journal, everything else shares one
// bucket so the map can never grow with RCODE diversity.
func rcodeBucket(rcode int) int {
	if rcode > maxRcodeBucket {
		return maxRcodeBucket
	}
	if rcode < 0 { // defensive: a negative index would nil-deref the bucket
		return 0
	}
	return rcode
}

func (j *rcodeJournal) record(rcode int, qname string) {
	j.byRcode[rcodeBucket(rcode)].Inc(qname)
}

// topAll returns the top-n domains per RCODE. The bucket map is immutable
// after construction, so no lock is needed; empty buckets are omitted.
func (j *rcodeJournal) topAll(n int) map[int][]topk.Entry[string] {
	out := make(map[int][]topk.Entry[string], len(j.byRcode))
	for rc, m := range j.byRcode {
		if entries := m.TopN(n); len(entries) > 0 {
			out[rc] = entries
		}
	}
	return out
}

// NewJournal creates a Journal. journalCapacity bounds the per-RCODE domain
// journal (capacity <= 0 applies the topk package default).
func NewJournal(journalCapacity int) *Journal {
	byRcode := make(map[int]*topk.Map[string], maxRcodeBucket+1)
	for rc := range maxRcodeBucket + 1 {
		byRcode[rc] = topk.New[string](journalCapacity)
	}
	return &Journal{
		journal: &rcodeJournal{byRcode: byRcode},
		created: time.Now(),
	}
}

// Record updates the aggregated counters and, for non-hit results, the
// per-RCODE domain journal. Pure memory: four atomic adds + two combo-index
// switches. Must not be called after Close (there is none — the Journal is
// owned by the cache and dies with it).
func (m *Journal) Record(r *RequestRecord) {
	c := &m.cnt
	elapsed := r.Elapsed
	us := elapsed.Microseconds()
	// Shard pick: the elapsed NANOsecond low bits — sub-microsecond queries
	// (the whole cache-hit path) carry us==0, so a microsecond pick would
	// funnel every fast query into shard 0; the nanosecond bits vary
	// per-core (each core reads its own counter) and distribute.  The pick
	// only trades contention, never accuracy: every add lands in exactly
	// one shard, Snapshot sums them back.
	sh := uint(elapsed.Nanoseconds()) & (cntShards - 1) //nolint:gosec // G115: only the low 4 bits feed the shard mask
	c.totalElapsedUS[sh].Add(us)
	c.latency[sh][latencyBucket(us)].Add(1)
	c.resultProto[sh][resultIndex(r.Result)*protoCount+protocolIndex(r.Protocol)].Add(1)
	c.rcodeDnssecPoison[sh][rcodeIndex(r.Rcode)*(dnssecCount*poisonCount)+
		dnssecIndex(r.DNSSECStatus)*poisonCount+boolIndex(r.Poisoned)].Add(1)

	if r.Result != ResultHit && r.Qname != "" {
		// Opaque relay records carry no qname — there is nothing to list.
		m.journal.record(r.Rcode, r.Qname)
	}
}

// resultIndex maps a Result classification to its combo-slot index.
func resultIndex(result string) int {
	switch result {
	case ResultHit:
		return idxResultHit
	case ResultMiss:
		return idxResultMiss
	case ResultStale:
		return idxResultStale
	case ResultZone:
		return idxResultZone
	case ResultAny:
		return idxResultAny
	case ResultACL:
		return idxResultACL
	case ResultSpecial:
		return idxResultSpecial
	case ResultRejected:
		return idxResultRejected
	case ResultError:
		return idxResultError
	case ResultBlocked:
		return idxResultBlocked
	case ResultBadcookie:
		return idxResultBadcookie
	case ResultRelayed:
		return idxResultRelayed
	default:
		return idxResultOther
	}
}

// protocolIndex maps a transport label to its combo-slot index.  The labels
// mirror the config.Proto* constants (stats is a foundation package and
// cannot import config) — they are the values the protocol listeners put on
// edns.RequestMeta.Protocol; an unknown label lands in Other and stays
// visible in the output.
func protocolIndex(protocol string) int {
	switch protocol {
	case "udp":
		return idxProtoUDP
	case "tcp":
		return idxProtoTCP
	case "tls":
		return idxProtoTLS
	case "quic":
		return idxProtoQUIC
	case "https":
		return idxProtoHTTPS
	case "http3":
		return idxProtoHTTP3
	case "dtls":
		return idxProtoDTLS
	case "dnscrypt":
		return idxProtoDNSCrypt
	case "dnscrypt-tcp":
		return idxProtoDNSCryptTCP
	case "tlcp":
		return idxProtoTLCP
	case "http-tlcp":
		return idxProtoHTTPTLCP
	case "dtlcp":
		return idxProtoDTLCP
	case "odoh":
		return idxProtoODoH
	case "odoh3":
		return idxProtoODoH3
	case "odoh-tlcp":
		return idxProtoODoHTLCP
	case "odoh-relay":
		return idxProtoODoHRelay
	case "odoh3-relay":
		return idxProtoODoH3Relay
	case "odoh-tlcp-relay":
		return idxProtoODoHTLCPRelay
	case "dnscrypt-relay":
		return idxProtoDNSCryptRelay
	case "dnscrypt-tcp-relay":
		return idxProtoDNSCryptTCPRelay
	case "json":
		return idxProtoJSON
	case "json3":
		return idxProtoJSON3
	case "json-tlcp":
		return idxProtoJSONTLCP
	default:
		return idxProtoOther
	}
}

// rcodeIndex folds every RCODE above 5 into the "other" slot — the combo
// counters deliberately track only the six most common rcodes, a bounded
// shape that intentionally diverges from the journal's 0..23 rcode buckets.
func rcodeIndex(rcode int) int {
	if rcode < 0 || rcode > idxRcodeOther-1 {
		return idxRcodeOther
	}
	return rcode
}

// dnssecIndex maps a DNSSEC validation status to its combo-slot index.
func dnssecIndex(status string) int {
	switch status {
	case "secure":
		return idxDNSSECSecure
	case "insecure":
		return idxDNSSECInsecure
	case "bogus":
		return idxDNSSECBogus
	default:
		return idxDNSSECNone
	}
}

// boolIndex maps a bool to its combo-slot half (poisoned).
func boolIndex(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ResetCounters zeroes all atomic counters and reports how many recorded
// queries the discarded aggregates summed to.  A query landing mid-reset
// is not part of the count.  Used by the .stats.clear CHAOS control
// endpoint.
func (m *Journal) ResetCounters() int64 {
	c := &m.cnt
	var total int64
	for sh := range cntShards {
		for j := range c.resultProto[sh] {
			total += c.resultProto[sh][j].Swap(0)
		}
	}
	for sh := range cntShards {
		for j := range c.rcodeDnssecPoison[sh] {
			c.rcodeDnssecPoison[sh][j].Store(0)
		}
	}
	for sh := range cntShards {
		for j := range c.latency[sh] {
			c.latency[sh][j].Store(0)
		}
	}
	for sh := range cntShards {
		c.totalElapsedUS[sh].Store(0)
	}
	return total
}

// ResetJournal clears the per-RCODE domain journal and reports how many
// (rcode, qname) counters it dropped.  Used by the .querylog.clear CHAOS
// control endpoint.
func (m *Journal) ResetJournal() int64 {
	var n int64
	for _, mm := range m.journal.byRcode {
		n += int64(mm.Len())
		mm.Clear()
	}
	return n
}

// Snapshot returns a best-effort view of the counters and the per-RCODE
// top-N journal (top 10 per RCODE).  NOT a consistent point-in-time view:
// counters are read without stopping writers, so a query completing
// mid-snapshot can land in Total but miss a dimension bucket (or vice
// versa) — per-line percentages are computed against the result-array
// total, and the rcode line may differ by in-flight queries.  entryCount is
// the cache's entry count, passed through from the caller.
func (m *Journal) Snapshot(entryCount int64) *StatsResult {
	s := &StatsResult{
		Entries:    entryCount,
		TopByRcode: m.journal.topAll(10),
		Uptime:     time.Since(m.created),
	}
	c := &m.cnt
	for idx := range resultCount * protoCount {
		v := int64(0)
		for sh := range cntShards {
			v += c.resultProto[sh][idx].Load()
		}
		if v == 0 {
			continue
		}
		result, proto := idx/protoCount, idx%protoCount
		s.Total += v
		switch result {
		case idxResultHit:
			s.Hits += v
		case idxResultMiss:
			s.Misses += v
		case idxResultStale:
			s.Stales += v
		case idxResultZone:
			s.Zones += v
		case idxResultAny:
			s.Any += v
		case idxResultACL:
			s.ACL += v
		case idxResultSpecial:
			s.Special += v
		case idxResultRejected:
			s.Rejected += v
		case idxResultError:
			s.Errors += v
		case idxResultBlocked:
			s.Blocked += v
		case idxResultBadcookie:
			s.Badcookie += v
		case idxResultRelayed:
			s.Relayed += v
		case idxResultOther:
			s.OtherResult += v
		}
		switch proto {
		case idxProtoUDP:
			s.UDP += v
		case idxProtoTCP:
			s.TCP += v
		case idxProtoTLS:
			s.TLS += v
		case idxProtoQUIC:
			s.QUIC += v
		case idxProtoHTTPS:
			s.HTTPS += v
		case idxProtoHTTP3:
			s.HTTP3 += v
		case idxProtoDTLS:
			s.DTLS += v
		case idxProtoDNSCrypt:
			s.DNSCrypt += v
		case idxProtoDNSCryptTCP:
			s.DNSCryptTCP += v
		case idxProtoTLCP:
			s.TLCP += v
		case idxProtoHTTPTLCP:
			s.HTTPTLCP += v
		case idxProtoDTLCP:
			s.DTLCP += v
		case idxProtoODoH:
			s.ODoH += v
		case idxProtoODoH3:
			s.ODoH3 += v
		case idxProtoODoHTLCP:
			s.ODoHTLCP += v
		case idxProtoODoHRelay:
			s.ODoHRelay += v
		case idxProtoODoH3Relay:
			s.ODoH3Relay += v
		case idxProtoODoHTLCPRelay:
			s.ODoHTLCPRelay += v
		case idxProtoDNSCryptRelay:
			s.DNSCryptRelay += v
		case idxProtoDNSCryptTCPRelay:
			s.DNSCryptTCPRelay += v
		case idxProtoJSON:
			s.JSON += v
		case idxProtoJSON3:
			s.JSON3 += v
		case idxProtoJSONTLCP:
			s.JSONTLCP += v
		case idxProtoOther:
			s.OtherProto += v
		}
	}
	for idx := range rcodeCount * dnssecCount * poisonCount {
		v := int64(0)
		for sh := range cntShards {
			v += c.rcodeDnssecPoison[sh][idx].Load()
		}
		if v == 0 {
			continue
		}
		rc, rem := idx/(dnssecCount*poisonCount), idx%(dnssecCount*poisonCount)
		dnssec, poison := rem/poisonCount, rem%poisonCount
		switch rc {
		case 0:
			s.Noerror += v
		case 1:
			s.Formerr += v
		case 2:
			s.Servfail += v
		case 3:
			s.NXDomain += v
		case 4:
			s.Notimp += v
		case 5:
			s.Refused += v
		default:
			s.Other += v
		}
		switch dnssec {
		case idxDNSSECSecure:
			s.Secure += v
		case idxDNSSECInsecure:
			s.Insecure += v
		case idxDNSSECBogus:
			s.Bogus += v
		}
		if poison == 1 {
			s.Poisoned += v
		}
	}
	for i := range latencyBucketCount {
		var t int64
		for sh := range cntShards {
			t += c.latency[sh][i].Load()
		}
		s.Latency[i] = t
	}
	var totalUS int64
	for sh := range cntShards {
		totalUS += c.totalElapsedUS[sh].Load()
	}
	s.TotalElapsedUS = totalUS
	return s
}

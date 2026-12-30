package stats

import (
	"sync"
	"time"
)

// RequestRecord captures per-query metadata. Every query updates the
// counters; non-hit results with a qname also enter the per-RCODE top-N
// domain journal (opaque relay records carry none).
type RequestRecord struct {
	Qname        string        // normalized FQDN ("" for opaque relay records)
	Protocol     string        // 'udp','tcp','tls','quic','https','http3','dtls','dnscrypt','dnscrypt-tcp','dnscrypt-relay','dnscrypt-tcp-relay','tlcp','http-tlcp','dtlcp','odoh','odoh3','odoh-tlcp','odoh-relay','odoh3-relay','odoh-tlcp-relay','json','json3','json-tlcp'
	Result       string        // the Result* classification
	Elapsed      time.Duration // query elapsed time (monotonic clock)
	Rcode        int           // DNS response code (-1 = no DNS rcode: opaque relay traffic, the "other" bucket)
	Poisoned     bool          // true when DNS poison was detected
	DNSSECStatus string        // 'secure','insecure','bogus', or ''
}

// requestRecordPool reuses RequestRecord structs — one is allocated per
// query on the recording path.
var requestRecordPool = sync.Pool{New: func() any { return new(RequestRecord) }}

// AcquireRequestRecord returns a zeroed RequestRecord from the pool —
// zeroed at acquire, so an acquire-without-release path can never ship a
// dirty record into the journal.
func AcquireRequestRecord() *RequestRecord {
	r := requestRecordPool.Get().(*RequestRecord)
	*r = RequestRecord{}
	return r
}

// ReleaseRequestRecord returns a record to the pool after Record.
func ReleaseRequestRecord(r *RequestRecord) {
	*r = RequestRecord{}
	requestRecordPool.Put(r)
}

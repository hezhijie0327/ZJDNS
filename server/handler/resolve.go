package handler

import (
	"context"
	"zjdns/cache"
	"zjdns/edns"
	"zjdns/internal/pool"
	"zjdns/internal/ttl"
	"zjdns/server/resolver"

	zdnsutil "zjdns/internal/dnsutil"
)

// Secondary resolves an additional QTYPE for an in-flight query: cache
// first (fresh entries only — stale secondary data would be served with its
// full stored TTL and no stale-answer EDE), then singleflight resolution
// through the shared pending group.  This is the single implementation of
// the lookup pattern the MQTYPE QTx merge and the DNS64 A-lookup share.
type Secondary struct {
	store    cache.Store
	resolver Resolver
	pending  *PendingRequests
}

// NewSecondary creates a Secondary lookup from the shared chain
// collaborators (nil store/pending skip those stages).
func NewSecondary(store cache.Store, res Resolver, pending *PendingRequests) *Secondary {
	return &Secondary{store: store, resolver: res, pending: pending}
}

// Lookup returns the resolution result for qname/qtype, preferring a fresh
// cache entry.  Cached NODATA answers are returned as-is (empty Answer) —
// the caller decides what an empty answer means for its transform.
func (s *Secondary) Lookup(ctx context.Context, qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption) *resolver.QueryResult {
	if s.store != nil {
		if entry, found, isExpired := s.store.Get(qname, qtype, qclass, ecsOpt); found {
			ok := !isExpired && entry.Unpack() == nil
			// Read everything the wire carries BEFORE releasing it: the
			// release is a sync.Pool.Put, and another goroutine can
			// AcquireWire and overwrite the buffer between the Put and
			// these reads.
			rcode, authoritative := entry.WireRcode(), entry.WireAuthoritative()
			// The pooled TTL-offset slice and the pooled response wire are
			// released on every path — the unpacked RR sections reference
			// neither.  The entry shell releases LAST (runs after the
			// struct-literal reads below).
			defer cache.ReleaseEntry(entry)
			entry.ReleaseOffsets()
			pool.ReleaseWire(entry.ResponseWire)
			cache.ReleaseTTLOffsets(entry.NoDNSSECOffsets)
			pool.ReleaseWire(entry.NoDNSSECWire)
			if ok {
				// Serve the REMAINING TTL: the stored wire carries original
				// TTLs and this path skips the offset-table decay the serve
				// path applies.  Cacheable stays false — the data is already
				// cached, and re-storing it would reset the entry's TTL
				// lease without an upstream revalidation.
				elapsed := ttl.Elapsed(entry.Timestamp)
				return &resolver.QueryResult{
					Answer:     zdnsutil.ProcessRecords(entry.Answer, elapsed, true, true),
					Authority:  zdnsutil.ProcessRecords(entry.Authority, elapsed, true, true),
					Additional: zdnsutil.ProcessRecords(entry.Additional, elapsed, true, true),
					Validated:  entry.Validated, Rcode: rcode, Authoritative: authoritative,
					// The RFC 5155 §9.2 mark rides along: DNS64 and the CNAME
					// aggregation fold the AD-ineligibility from here.
					DNSSECADSuppressed: entry.ADSuppressed,
					Cacheable:          false,
				}
			}
		}
	}
	query := func() *resolver.QueryResult {
		return s.resolver.Query(ctx, Question{Name: qname, Qtype: qtype, Qclass: qclass}, ecsOpt)
	}
	if s.pending != nil {
		// The secondary query carries no CD (RFC 6840 §5.9 CD semantics live
		// in the resolver's own question construction) — the key bit is
		// constant false for every secondary lookup of one name.
		return s.pending.DoJoin(qname, qtype, qclass, ecsOpt, false, query)
	}
	return query()
}

// StoreIfCacheable writes a resolution result through the resolver's single
// cache-write funnel — the one cacheability gate every writer shares (miss
// path, background refreshes, MQTYPE merge, fallback fill).  Returns true
// when the entry was written; the gate's contract is documented there.
func StoreIfCacheable(store cache.Store, qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, qr *resolver.QueryResult) bool {
	return resolver.StoreIfCacheable(store, qname, qtype, qclass, ecsOpt, qr)
}

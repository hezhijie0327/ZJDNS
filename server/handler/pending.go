package handler

import (
	"errors"
	"fmt"
	"net/netip"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pending"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// --- Exported type ---

// PendingRequests deduplicates concurrent identical queries.  When multiple
// clients query the same name+type+ECS before the result is cached, only the
// first query (leader) is sent upstream.  Followers block until the leader
// completes, then receive the same result.  This reduces upstream load and
// closes the window for cache-poisoning attacks that exploit concurrent
// identical queries.
type PendingRequests struct {
	cg *pending.CallGroup[PendingKey, *resolver.QueryResult]
}

// --- Types ---

// PendingKey is a pre-computed cache key for deduplicating concurrent identical
// queries.  It mirrors the cache lookup key (qname, qtype, qclass, ecs_addr,
// ecs_prefix) plus the resolution CD bit — the only per-client flag that
// changes the resolver's verdict (dnssec_enforce masks a bogus response into
// SERVFAIL for CD=0 and serves it for CD=1), so a CD=0 and a CD=1 query for
// the same name must never share one dedup result.
type PendingKey struct {
	qname  string
	qtype  uint16
	qclass uint16
	// ecsAddr holds the ECS source address as a comparable value — the
	// per-query String() a string key paid allocated on every leader join.
	// The zero Addr means "no ECS".
	ecsAddr   netip.Addr
	ecsPrefix uint8
	cd        bool
}

const pendingRequestCapacity = 10000 // safety bound against unbounded growth

// errPendingEvicted is delivered to followers when their in-flight leader
// call is LRU-evicted before completion — the query must surface as SERVFAIL
// rather than being silently dropped.
var errPendingEvicted = errors.New("pending request evicted before completion")

// NewPendingRequests creates a PendingRequests ready for use.
func NewPendingRequests() *PendingRequests {
	return &PendingRequests{
		cg: pending.NewCallGroup[PendingKey, *resolver.QueryResult](
			pendingRequestCapacity,
			config.DefaultPendingFollowerTimeout,
			cloneQueryResult,
		),
	}
}

// --- Exported methods ---

// Join checks whether an identical query is already in flight.  If so, it
// blocks until the leader finishes and returns the shared result with
// follower=true.  If not, the caller becomes the leader: Join returns
// (token, nil, false) and the leader must call Done with that same token
// after the upstream query completes.
func (p *PendingRequests) Join(qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, cd bool) (pending.Token[PendingKey, *resolver.QueryResult], *resolver.QueryResult, bool) {
	key := BuildPendingKey(qname, qtype, qclass, ecsOpt, cd)

	tok, qr, err, follower := p.cg.Join(key)
	if !follower {
		return tok, nil, false // leader
	}

	if errors.Is(err, pending.ErrTimeout) {
		if log.IsDebug() {
			log.Debugf("CACHE: pending-request follower timeout for %s (type=%s)", qname, dns.TypeToString[qtype])
		}
		return pending.Token[PendingKey, *resolver.QueryResult]{}, &resolver.QueryResult{Err: fmt.Errorf("pending request timeout for %s %s", qname, dns.TypeToString[qtype])}, true
	}
	if errors.Is(err, pending.ErrEvicted) {
		return pending.Token[PendingKey, *resolver.QueryResult]{}, &resolver.QueryResult{Err: errPendingEvicted}, true
	}
	// Normal follower: leader completed and shared the result.
	if qr == nil {
		return pending.Token[PendingKey, *resolver.QueryResult]{}, &resolver.QueryResult{Err: errors.New("pending request returned nil result")}, true
	}
	return pending.Token[PendingKey, *resolver.QueryResult]{}, qr, true
}

// Done stores the result and wakes all waiting followers under the leader
// token from Join — publishing by key would let an evicted leader's
// result land in a replacement entry.
func (p *PendingRequests) Done(tok pending.Token[PendingKey, *resolver.QueryResult], result *resolver.QueryResult) {
	p.cg.Done(tok, result, nil)
}

// DoJoin handles the leader/follower pattern for singleflight dedup.  If a
// follower, it returns the shared result from an in-flight query.  If the
// caller is the leader, it executes fn, stores the result, and returns it.
func (p *PendingRequests) DoJoin(qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, cd bool, fn func() *resolver.QueryResult) *resolver.QueryResult {
	tok, qr, follower := p.Join(qname, qtype, qclass, ecsOpt, cd)
	if follower {
		return qr
	}
	// Panic containment (mirrors ResultGroup.Do): a panicking leader must
	// still publish an error and release the key — otherwise the entry
	// never completes and later queries eat the full follower timeout.
	// The panic is re-raised for the bridge's HandlePanic.
	defer func() {
		if r := recover(); r != nil {
			p.Done(tok, &resolver.QueryResult{Err: fmt.Errorf("pending leader panic: %v", r)})
			panic(r)
		}
	}()
	result := fn()
	p.Done(tok, result)
	return result
}

// cloneQueryResult returns a deep copy of qr where the Answer, Authority,
// and Additional slices and their RRs are cloned so the result can be safely
// shared with singleflight followers without racing on RR header fields.
func cloneQueryResult(qr *resolver.QueryResult) *resolver.QueryResult {
	if qr == nil {
		return nil
	}
	cloned := *qr
	cloned.Answer = zdnsutil.CloneRRs(qr.Answer)
	cloned.Authority = zdnsutil.CloneRRs(qr.Authority)
	cloned.Additional = zdnsutil.CloneRRs(qr.Additional)
	return &cloned
}

// --- Unexported helpers ---

// BuildPendingKey constructs a PendingKey from the given parameters.
func BuildPendingKey(qname string, qtype, qclass uint16, ecsOpt *edns.ECSOption, cd bool) PendingKey {
	ecsAddr, ecsPrefix := netip.Addr{}, uint8(0)
	if ecsOpt != nil && len(ecsOpt.Address) > 0 {
		ecsAddr, _ = netip.AddrFromSlice(ecsOpt.Address)
		ecsPrefix = ecsOpt.SourcePrefix
	}
	return PendingKey{
		qname:     qname,
		qtype:     qtype,
		qclass:    qclass,
		ecsAddr:   ecsAddr,
		ecsPrefix: ecsPrefix,
		cd:        cd,
	}
}

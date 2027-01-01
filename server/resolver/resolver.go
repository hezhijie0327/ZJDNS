// Package resolver implements DNS query resolution through upstream servers or
// built-in recursive resolution with CNAME chasing and DNSSEC validation.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"
	"zjdns/internal/pool"
	"zjdns/internal/statestore"
	"zjdns/server/resolver/dnssec"
	"zjdns/server/resolver/probe"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	dnsforkutil "codeberg.org/miekg/dns/dnsutil"
)

// Question is a DNS question decoupled from the underlying DNS library's representation.
type Question struct {
	Name   string
	Qtype  uint16
	Qclass uint16
	// CD carries the client's RFC 4035 §5.5 Checking-Disabled bit into
	// resolution: with dnssec_enforce on, a CD=1 query receives the full
	// response even when validation failed (no AD assertion, never cached),
	// while CD=0 still fails closed (SERVFAIL).
	CD bool
	// AlgoSignal carries the validating downstream client's RFC 6975
	// DAU/DHU/N3U options — copied onto outbound queries only when the
	// resolver itself does not validate (§4.2.2 MUST); nil when the client
	// sent none of them.
	Algo *edns.AlgoSignal
}

// DNSSECError wraps a DNSSEC validation failure with the RFC 8914 EDE code.
type DNSSECError struct {
	EDECode uint16
	Message string
}

// QueryResult bundles the return values of a DNS resolution query at the
// public API boundary.
type QueryResult struct {
	Answer        []dns.RR
	Authority     []dns.RR
	Additional    []dns.RR
	Rcode         uint16 // response rcode (e.g. NXDOMAIN) — default NOERROR
	Validated     bool
	Authoritative bool // AA flag of the response (RFC 10029 §3.4 flag match)
	Cacheable     bool
	ECS           *edns.ECSOption
	Server        string
	Poisoned      bool
	UpstreamEDE   *dns.EDE // EDE code captured from upstream response (per-query, no data race)
	DNSSECEDE     uint16   // DNSSEC EDE from recursive validation (per-query, no cross-query race)
	// DNSSECEDEText is the human-readable EDE extra text paired with
	// DNSSECEDE (RFC 8914 §2.2) — empty when the code alone is enough.
	// Forward validation failures use it to name the actionable cause (an
	// upstream that strips RRSIGs), so the client's EDE is self-explanatory.
	DNSSECEDEText string
	// DNSSECADSuppressed marks a walk that validated but whose RFC 5155
	// §9.2 / RFC 4035 §3.2.3 AD eligibility an opt-out (or asterisk) proof
	// denies: the response builders must not set the AD bit, and the cache
	// stores the mark so hits keep it off (per-query, no cross-query race).
	DNSSECADSuppressed bool
	// DNSSECSigner / DNSSECKeyTag carry the RFC 6840 §3.1 bad-cache failure
	// identity alongside DNSSECEDE — the signer zone (RRSIG Signer Name) and
	// failing key tag that caused a DNSSEC validation failure (per-query, no
	// cross-query race; both zero for non-DNSSEC failures).
	DNSSECSigner string
	DNSSECKeyTag uint16
	Truncated    bool // TC bit from upstream response
	// DenialProof carries the RRSIG-verified NSEC/NSEC3 records behind a
	// validated negative answer (recursive mode only).  RFC 8198 aggressive
	// negative caching indexes exactly these records — the raw authority
	// section may hold unverified extras that must never drive synthesis.
	DenialProof []dns.RR
	// CryptoValidated reports that Validated rests on fresh cryptographic
	// verification (recursive walk or forward chain-of-trust validation) rather
	// than a provenance-free cache reuse (such as a cached CNAME hop). RFC 8198
	// wildcard indexing only consumes results validated this way.
	CryptoValidated bool
	// CompactRestored marks an NXDOMAIN result whose rcode was restored
	// from a compact answer's NXNAME signal (RFC 9824 §5.1).  Downstream
	// serving of the cached entry must honor the CO-bit contract: clients
	// that did not signal CO get the entry as NODATA, not NXDOMAIN.
	CompactRestored bool
	Err             error
}

// BuildQueryFunc is a function type that constructs a DNS query message from a
// question, ECS option, and connection parameters.
type BuildQueryFunc func(question Question, ecs *edns.ECSOption, recursionDesired, isSecureConnection bool) *dns.Msg

// CIDRMatcher is the interface for matching IP addresses against ruleset tags
// with optional tags.
type CIDRMatcher interface {
	MatchIP(ip, tag string) (matched, exists bool)
	HasIPTag(tag string) bool
}

// upstreamSet holds the configured upstream server list. It is written
// exactly once at startup (ConfigureServers) and read-only afterwards —
// no reload support exists.
type upstreamSet struct {
	servers []*config.UpstreamServer
}

// Resolver handles DNS query resolution by dispatching to upstream servers or
// built-in recursive resolution with CNAME chasing and DNSSEC validation.
type Resolver struct {
	queryClient UpstreamClient
	edns        *edns.Handler
	cidr        CIDRMatcher
	buildMsg    BuildQueryFunc
	upstream    *upstreamSet
	recursive   *Recursive
	cname       *Chaser
	validator   *Validator
	cache       cache.Store // DNS response cache for NS A/AAAA lookups

	// failures is the RFC 9520 negative cache of resolution failures
	// (qname/qtype/qclass → short-TTL SERVFAIL with EDE).
	failures *lrumap.Map[failureKey, *failureEntry]

	// failLatch is the per-upstream consecutive-failure latch (cooldown
	// skip for dead forwarding upstreams).
	failLatch *upstreamLatch

	// fallbackTimeout is the delayed-adoption gate for fallback upstreams
	// (zero applies config.DefaultFallbackTimeout — tests override it).
	fallbackTimeout time.Duration

	recursiveProxyURL string // proxy for recursive mode (from protocol=recursive upstream)
}

// Validator holds the DNSSEC and poison detection components for response
// validation.
type Validator struct {
	Crypto      *dnssec.CryptoValidator // Full cryptographic DNSSEC validation
	Poisonguard PoisonDetector          // DNS poison detection seam (defense.Detector in production)
}

// UpstreamClient is the interface for sending DNS queries to upstream servers,
// defined in the consumer package so the resolver depends on an abstraction.
type UpstreamClient interface {
	ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result
}

// Config bundles the dependencies needed to construct a Resolver.
type Config struct {
	QueryClient    UpstreamClient
	Crypto         *dnssec.CryptoValidator
	PoisonDetector PoisonDetector // gated per-query by Recursive.poisonguard
	EDNS           *edns.Handler
	CIDRMatcher    CIDRMatcher
	BuildMsg       BuildQueryFunc
	Cache          cache.Store
	// AddressFamily restricts recursive fan-out to one address family
	// ("dual" | "ipv4" | "ipv6" — from server.features.address_family).
	AddressFamily string
	// DelegationMaxEntries bounds the in-memory zone-cut delegation cache
	// (<= 0 applies the config default).
	DelegationMaxEntries int
	// StateStore is a namespace view of the unified multi-namespace state
	// file (features.state_file); nil = memory-only delegation cache.  The
	// delegation disk cap lives in the server's unified state maintenance
	// (features.cache.delegation.limit.disk).
	StateStore *statestore.Namespace
	Ctx        context.Context // lifecycle context propagated to Recursive for probes
}

// chainPrefetchPending deduplicates concurrent chain prefetches per name —
// one goroutine per distinct zone at a time (the fetches themselves merge
// through the validator's singleflight; the pending group bounds the
// goroutine spawn, not the network).
var chainPrefetchPending = pending.NewGroup[string]()

// ErrCIDRFilterRefused is returned when all A/AAAA records are filtered by
// CIDR rules.
var ErrCIDRFilterRefused = errors.New("cidr_filter_refused")

func (e *DNSSECError) Error() string {
	return fmt.Sprintf("DNSSEC validation failed [EDE %d]: %s", e.EDECode, e.Message)
}

// dnssecEDEError builds a DNSSECError from an EDE code stored as uint64
// (matching atomic.Uint64.Load()), shared between upstream query result
// handlers to keep EDE construction in one place.
func dnssecEDEError(edeCode uint64) *DNSSECError {
	return &DNSSECError{
		EDECode: uint16(edeCode),                                                                                                     //nolint:gosec // G115: EDE code — protocol-bounded uint16
		Message: fmt.Sprintf("upstream rejected response (EDE %d: %s)", uint16(edeCode), dns.ExtendedErrorToString[uint16(edeCode)]), //nolint:gosec // G115: EDE code — protocol-bounded uint16
	}
}

func (u *upstreamSet) list() []*config.UpstreamServer {
	return u.servers
}

func (u *upstreamSet) store(s []*config.UpstreamServer) {
	u.servers = s
}

// New creates a new Resolver from the given Config.
func New(cfg *Config) (*Resolver, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	if cfg.EDNS == nil {
		return nil, errors.New("EDNS handler is required")
	}
	if cfg.BuildMsg == nil {
		return nil, errors.New("BuildMsg function is required")
	}
	if cfg.QueryClient == nil {
		return nil, errors.New("QueryClient is required")
	}
	if cfg.Cache == nil {
		return nil, errors.New("cache is required")
	}
	r := &Resolver{
		queryClient:     cfg.QueryClient,
		edns:            cfg.EDNS,
		cidr:            cfg.CIDRMatcher,
		buildMsg:        cfg.BuildMsg,
		upstream:        &upstreamSet{},
		cache:           cfg.Cache,
		failures:        newFailureLRU(),
		failLatch:       newUpstreamLatch(),
		fallbackTimeout: config.DefaultFallbackTimeout,
	}
	delegationMax := cfg.DelegationMaxEntries
	if delegationMax <= 0 {
		delegationMax = config.DefaultMaxDelegationEntries
	}
	r.recursive = &Recursive{
		resolver:      r,
		cache:         cfg.Cache,
		delegations:   lrumap.NewSharded[string, *delegationEntry](delegationMax),
		nsAddrFmt:     lrumap.NewSharded[string, *nsAddrFmtEntry](config.DefaultNSAddrFmtCacheSize),
		dnames:        newDNAMECache(),
		ctx:           cfg.Ctx,
		addressFamily: cfg.AddressFamily,
	}
	if cfg.StateStore != nil {
		r.recursive.loadDelegationNS(cfg.StateStore, delegationMax)
	}
	r.cname = &Chaser{resolver: r}
	r.validator = &Validator{Crypto: cfg.Crypto, Poisonguard: cfg.PoisonDetector}
	return r, nil
}

// DelegationCount returns the number of cached zone-cut delegations.
func (r *Resolver) DelegationCount() int { return r.recursive.delegations.Len() }

// CleanupDelegations physically removes expired delegation entries.
func (r *Resolver) CleanupDelegations() {
	r.recursive.CleanupDelegations()
}

// FlushDelegationSpill pushes the in-memory delegation cache to the spill
// namespace (shutdown hook — the unified store itself is closed by the
// server afterwards).
func (r *Resolver) FlushDelegationSpill() {
	r.recursive.flushDelegationSpill()
}

// ConfigureServers initializes the upstream server list.
func (r *Resolver) ConfigureServers(servers []config.UpstreamServer) {
	active := make([]*config.UpstreamServer, 0, len(servers))
	for i := range servers {
		s := &servers[i]
		if s.Protocol == "" {
			s.Protocol = config.ProtoUDP
		}
		// Normalize the protocol string once at registration — the client
		// lowercases it per query on the upstream hot path (strings.ToLower
		// scan per request).  Config values are lowercase (config.Proto*),
		// so this is a no-op in practice and a safety net for hand-built
		// configs.
		s.Protocol = strings.ToLower(s.Protocol)
		if s.IsRecursive() && r.recursive != nil {
			if s.Proxy != "" {
				r.recursiveProxyURL = s.Proxy
			}
			r.recursive.dnssecEnforce = r.recursive.dnssecEnforce || s.EnforcesDNSSEC()
			r.recursive.spoofguard = r.recursive.spoofguard || s.HasDefense(config.DefenseSpoofguard)
			r.recursive.splitguard = r.recursive.splitguard || s.HasDefense(config.DefenseSplitguard)
			r.recursive.poisonguard = r.recursive.poisonguard || s.HasDefense(config.DefensePoisonguard)
			r.recursive.hopguard = r.recursive.hopguard || s.HasDefense(config.DefenseHopguard)
			r.recursive.capsguard = r.recursive.capsguard || s.HasDefense(config.DefenseCapsguard)
			// RFC 10029: the recursive walk bundles the configured types via
			// MQTYPE-Query when querying authorities.  Multiple recursive
			// upstreams concatenate here — dedup so the outbound
			// MQTYPE-Query never lists a QTx twice.
			for _, t := range s.MQType {
				if !slices.Contains(r.recursive.mqtype, t) {
					r.recursive.mqtype = append(r.recursive.mqtype, t)
				}
			}
		}
		active = append(active, s)
	}
	r.upstream.store(active)
	r.warmRootKeys(active)
}

// warmRootKeys spawns the background root-DNSKEY prefetch: the first signed
// query otherwise pays the whole cold fetch (a UDP truncation plus a TCP
// fallback on real networks — measured ~2 s against a distant upstream)
// inside its validation.  Best-effort: one goroutine per ConfigureServers,
// bound to the resolver's lifecycle context, failures silent (the first
// query re-runs the fetch through the same singleflight).
func (r *Resolver) warmRootKeys(active []*config.UpstreamServer) {
	if r.recursive == nil || !r.forwardDNSSECEnabled() || len(active) == 0 || r.validator.Crypto == nil {
		return
	}
	ctx := r.recursive.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	server := active[0]
	go func() {
		defer zdnsutil.HandlePanic("root DNSKEY warm-up")
		_ = r.validator.Crypto.WarmRootKeys(ctx, server.Address, r.forwardLookupFor(server))
	}()
	// The hedge's latency-ranked launch consumes ip_latency; measure the
	// configured upstreams once at startup so the ranking has an input
	// (a pure-forward deployment previously degraded to rotation).
	if r.cache != nil {
		addrs := make([]string, 0, len(active))
		for _, s := range active {
			addrs = append(addrs, s.Address)
		}
		go func() {
			defer zdnsutil.HandlePanic("upstream latency probe")
			probe.ProbeUpstreamAddrs(ctx, r.cache, addrs)
		}()
	}
}

// prefetchForwardChain pre-runs the DNSSEC chain walk for the question's
// parent zone WHILE the main query is in flight — the cold forward
// validation otherwise starts its serial DS/DNSKEY fetches only after the
// answer lands, costing the delegation depth in extra round trips on the
// client's critical path.  Spawn discipline: pending-group dedup per name
// (one goroutine per distinct zone), forward-only, validating-only.
func (r *Resolver) prefetchForwardChain(question Question, servers []*config.UpstreamServer) {
	if !r.forwardDNSSECEnabled() || len(servers) == 0 {
		return
	}
	server := servers[0]
	if server.IsRecursive() || server.Fallback {
		return
	}
	ctx := r.recursive.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	name := zdnsutil.Canonical(question.Name)
	if !chainPrefetchPending.Start(name) {
		return
	}
	go func() {
		defer chainPrefetchPending.Done(name)
		defer zdnsutil.HandlePanic("forward chain prefetch")
		_ = r.validator.Crypto.WarmChain(ctx, server.Address, name, r.forwardLookupFor(server))
	}()
}

// forwardLookupFor builds the auxiliary DO=1, CD=1 DS/DNSKEY lookup closure
// the forward validator resolves its chain through — the same closure
// validateForwardResponse uses, extracted so the warm-up shares it.
func (r *Resolver) forwardLookupFor(server *config.UpstreamServer) dnssec.LookupFunc {
	return func(lctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		qctx, cancel := context.WithTimeout(lctx, config.DefaultDNSQueryTimeout)
		defer cancel()
		q := pool.DefaultMessage.Get()
		defer pool.DefaultMessage.Put(q)
		dnsforkutil.SetQuestion(q, dnsforkutil.Fqdn(name), qtype)
		q.RecursionDesired = true
		q.CheckingDisabled = true
		q.Security = true
		q.UDPSize = pool.UDPBufferSize

		res := r.queryClient.ExecuteQuery(qctx, q, server)
		if res.Error != nil {
			return nil, res.Error
		}
		if res.Response == nil {
			return nil, errors.New("empty response")
		}
		defer pool.DefaultMessage.Put(res.Response)
		// Detach DEEP from the pooled message before returning it to the
		// pool: the fork's RRSIG.Verify canonicalizes the RRset it verifies
		// IN PLACE ("This changes the RR itself"), so two concurrent
		// validations sharing RR POINTERS (the chain prefetch beside the
		// main query — both resolve through this closure) write-read race
		// on the same records.  Slice copies detach nothing; every section
		// is cloned per caller.
		return &dns.Msg{
			Rcode: res.Response.Rcode, Truncated: res.Response.Truncated,
			Question: zdnsutil.CloneRRs(res.Response.Question),
			Answer:   zdnsutil.CloneRRs(res.Response.Answer),
			Ns:       zdnsutil.CloneRRs(res.Response.Ns),
			Extra:    zdnsutil.CloneRRs(res.Response.Extra),
		}, nil
	}
}

// UpstreamServers returns the current list of primary upstream servers.
func (r *Resolver) UpstreamServers() []*config.UpstreamServer {
	return r.upstream.list()
}

// TrustedAnchorKeyTags returns the key tags of the currently trusted root
// trust anchors (RFC 5011 managed store; nil when no validator is wired —
// no upstreams configured).  The CHAOS trustanchor endpoint's content.
func (r *Resolver) TrustedAnchorKeyTags() []uint16 {
	if r == nil || r.validator == nil || r.validator.Crypto == nil {
		return nil
	}
	return r.validator.Crypto.TrustedRootKeyTags()
}

// IsTrustedRootKeyTag implements the handler.Resolver sentinel check: true
// when the validator's trust-anchor store (embedded anchors + RFC 5011
// tracker state) currently holds an active root KSK with this key tag.
func (r *Resolver) IsTrustedRootKeyTag(tag uint16) bool {
	return r.validator != nil && r.validator.Crypto != nil && r.validator.Crypto.IsTrustedRootKeyTag(tag)
}

// Query resolves a DNS question by querying upstream servers.  Recursive
// resolution is never implicit: it only runs when a `protocol: recursive`
// upstream is explicitly configured — an empty upstream list resolves to
// "no upstream servers" (SERVFAIL), not built-in recursion.
func (r *Resolver) Query(ctx context.Context, question Question, ecs *edns.ECSOption) *QueryResult {
	// RFC 9520 §3.2: a cached resolution failure answers before any outgoing
	// query is issued.  Only ECS-less queries participate (see package comment).
	if ecs == nil {
		if qr := r.lookupCachedFailure(question); qr != nil {
			return qr
		}
	}
	servers := r.upstream.list()
	r.prefetchForwardChain(question, servers)
	qr := r.queryUpstream(ctx, question, ecs, servers)
	if ecs == nil {
		if qr.Err != nil {
			r.recordFailure(question, &qr)
		} else {
			// A success must drop any cached failure — otherwise the backoff
			// step of an intermittently-failing name ratchets toward the
			// 5-minute cap over its lifetime (RFC 9520 §3.2 tracks CURRENT,
			// not lifetime, failures).
			r.resetFailure(question)
		}
	}
	// Upstreams echo the case of the question they received into record
	// owners and rdata names — with CapsGuard that is our 0x20-randomized
	// case, which must never leak to clients (draft-vixie-dnsext-dns0x20-00
	// §5.4).  Fold every section here, at the single funnel all client-facing
	// results pass through (forward, recursive, MQTYPE and DNS64 secondary
	// lookups alike), so the miss path serves the same canonical lowercase
	// form the cache serves on hits.
	zdnsutil.FoldCase(qr.Answer)
	zdnsutil.FoldCase(qr.Authority)
	zdnsutil.FoldCase(qr.Additional)
	return &qr
}

// shuffleSlice shuffles the input slice in-place using the Fisher-Yates
// algorithm. The caller must own the slice exclusively — the backing array is
// mutated.
func shuffleSlice[T any](slice []T) {
	if len(slice) <= 1 {
		return
	}
	for i := len(slice) - 1; i > 0; i-- {
		j := rand.IntN(i + 1) //nolint:gosec // G404: Fisher-Yates shuffle — not cryptographic
		slice[i], slice[j] = slice[j], slice[i]
	}
}

package middleware

import (
	"context"
	"net"
	"slices"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/internal/dns64"
	"zjdns/internal/log"
	"zjdns/internal/pending"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
	"golang.org/x/sync/errgroup"
)

// Dependencies bundles every dependency needed by the middleware chain.
// It is constructed once at startup by the server wiring (initHandler) and
// passed to AssembleChain, which distributes the individual fields to each
// middleware.
//
// Required fields (must be non-nil):
//   - Config, Cache, EDNS, Resolver
//
// Optional fields (nil-checked before use):
//   - ZoneEvaluator, TagMatcher, Prober, PendingReqs, PendingRefrs,
//     DNS64, ACL, Closed, RefreshGroup, RefreshCtx, PrefetchCooldown
type Dependencies struct {
	// Core
	Config        *config.ServerConfig
	Cache         cache.Store
	EDNS          handler.EDNSHandler
	ZoneEvaluator handler.ZoneEvaluator
	TagMatcher    func(qname string, ip net.IP) map[string]bool

	// Resolution
	Resolver     handler.Resolver
	Prober       handler.LatencyProber
	PendingReqs  *handler.PendingRequests
	PendingRefrs *pending.Group[handler.PendingKey]

	// Optional features
	DNS64 *dns64.Synthesizer
	// ACL is the IP-based access-control middleware (server.acl); nil
	// (default) leaves it unwired — zero cost when unconfigured.
	ACL *ACL

	// Lifecycle
	Closed           func() bool
	RefreshGroup     *errgroup.Group
	RefreshCtx       context.Context
	PrefetchCooldown *handler.PrefetchCooldown
}

// AssembleChain builds the middleware chain from the given dependencies.
// The returned handler.QueryHandler is the outermost wrapper; calling
// ServeDNS on it runs the full pipeline.
//
// The chain definition is the ordered wrapper slice below — execution order
// is slice order (outermost first).  Wrapping runs tail-first, so each
// entry becomes one layer around the rest of the pipeline; conditional
// features (ACL, Zone, DNS64) simply extend the slice.  Adding a middleware
// means adding one entry (plus its Dependencies field, when it carries
// state) — there is no other registration point.
//
// Execution order (outermost → innermost):
//
//	Stats → Response → EDNS → MQTYPE → CacheStore → Validation
//	      → [ACL] → [Zone] → Special → Any → CacheLookup → [DNS64] → Resolution
func AssembleChain(deps *Dependencies) handler.QueryHandler {
	if deps == nil {
		panic("middleware: nil Dependencies — programming error")
	}

	// Secondary lookups (MQTYPE QTx, DNS64 A-query) share one cache-first /
	// singleflight implementation.
	secondary := handler.NewSecondary(deps.Cache, deps.Resolver, deps.PendingReqs)

	steps := make([]handler.Wrapper, 0, 13)
	steps = append(steps,
		// The single journal recording site — materialises the outcome
		// classification (qctx.Result) set by the deciding middleware.
		// Outermost layer, so Elapsed covers the full chain.
		&Stats{store: deps.Cache},
		// Response finalization: always runs, applies EDNS + restores domain.
		&Response{edns: deps.EDNS},
		// EDNS parsing + cookie validation — outside MQTYPE: EDNS.pre
		// performs the full request unpack (plain UDP/TCP listeners deliver
		// question-only messages), populating Pseudo before MQTYPE.pre's
		// findMQQUERY.
		&EDNS{edns: deps.EDNS},
		// RFC 10029 MQTYPE-Query: merges additional QTYPE responses into the
		// primary reply (recursive mode).  In forwarding mode Resolution
		// attaches the MQQUERY option itself; this middleware still merges
		// locally.  Positioned outside CacheStore so its post-phase runs
		// after CacheStore has built qctx.Res from ResolutionResult (miss
		// path), and inside EDNS so the MQTYPE-Query option is visible in
		// Pseudo before pre runs.
		&MQType{store: deps.Cache, secondary: secondary, slots: make(chan struct{}, DefaultMQTypeQTxConcurrency)},
		// Cache storage: runs after resolution, writes to cache + starts
		// probes.
		&CacheStore{store: deps.Cache, prober: deps.Prober, resolver: deps.Resolver},
		// Request validation — reject malformed queries early.
		&Validation{},
	)
	// IP-based access control (server.acl) — inside Validation, outside
	// Zone: policy refusals outrank zone rules and never reach the cache
	// layers (no lookup, no stale refresh).  Wired only when configured.
	if deps.ACL != nil {
		steps = append(steps, deps.ACL)
	}
	// Zone rule evaluation (short-circuit on match). The evaluator is
	// always wired by server.New, but guard for tests and embedded use.
	if deps.ZoneEvaluator != nil && deps.ZoneEvaluator.HasRules() {
		steps = append(steps, &Zone{
			evaluator:  deps.ZoneEvaluator,
			tagMatcher: deps.TagMatcher,
		})
	}
	steps = append(steps,
		// RFC 6761 §6 special-use registry — inside Zone (an operator rule
		// for a registry name outranks the registry default, §6.1.4/§6.2.4)
		// and outside Any (a registry name never reaches the ANY
		// short-circuit).  Always wired: registry handling is RFC-mandated
		// resolver behaviour, not operator configuration.
		&Special{},
		// RFC 8482 minimal ANY response — inside Special and (when mounted)
		// Zone: operator-defined rules and the registry run first and take
		// precedence; only unmatched ANY queries reach it.
		&Any{},
		// Cache lookup: short-circuits on fresh/stale hit.  The refresh
		// machinery (prefetch, stale strategies, background updates) is
		// delegated to the coordinator.
		&CacheLookup{
			store:             deps.Cache,
			refresh:           newRefreshCoordinator(deps),
			preferStale:       deps.Config.Server.Features.Cache.Entries.PreferStale,
			aggressiveNSEC:    deps.Config.Server.Features.Cache.AggressiveNSECEnabled(),
			dns64:             deps.DNS64 != nil,
			trustedRootKeyTag: deps.Resolver.IsTrustedRootKeyTag,
		},
	)
	// DNS64: a post-resolution transform — between CacheLookup and
	// Resolution so AAAA synthesis runs after the miss path resolved the
	// AAAAs (and their A companions via Secondary).
	if deps.DNS64 != nil {
		steps = append(steps, &DNS64{
			synthesizer: deps.DNS64,
			secondary:   secondary,
		})
	}
	steps = append(steps,
		// Terminal: upstream (first-win) or recursive walk with singleflight
		// dedup.  Ignores next — the chain's real end.
		&Resolution{
			resolver: deps.Resolver,
			pending:  deps.PendingReqs,
		},
	)

	// Innermost: no-op terminal stub — not reached in normal operation
	// (Resolution is always configured).  Resolution is the real terminal
	// — it ignores next and never calls this stub.
	var h handler.QueryHandler = handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		if log.IsDebug() {
			log.Debugf("QUERY: terminal stub reached — not reached in normal operation (Resolution is always configured)")
		}
		qctx.Res = handler.BuildResponseMsg(qctx.Req)
		qctx.Res.Rcode = dns.RcodeServerFailure
		return nil
	})
	// Tail-first wrapping: the last slice entry lands innermost, the first
	// (Stats) outermost.
	for _, step := range slices.Backward(steps) {
		h = step.Wrap(h)
	}
	return h
}

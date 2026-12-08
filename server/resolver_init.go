// Resolver construction and zone dynamic-content wiring: helpers used by
// init.go's initDNSResolver and initZoneAndRulesets.
package server

import (
	"context"
	"fmt"
	"net"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/statestore"
	"zjdns/server/defense"
	"zjdns/server/resolver"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// initResolver creates the upstream query client and DNS resolver from the
// given configuration.  The resolver is created before the handler so it can
// be injected into the middleware chain without two-phase init.
func initResolver(
	cfg *config.ServerConfig,
	queryClient *transport.Stack,
	cryptoValidator *dnssec.CryptoValidator,
	poisonDetector defense.Detector,
	ednsHandler *edns.Handler,
	cidrMatcher resolver.CIDRMatcher,
	cacheStore cache.Store,
	buildMsg func(q resolver.Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg,
	delegationNS *statestore.Namespace,
	backgroundCtx context.Context,
) (*resolver.Resolver, error) {
	r, err := resolver.New(&resolver.Config{
		QueryClient:          queryClient,
		Crypto:               cryptoValidator,
		PoisonDetector:       &poisonDetector,
		EDNS:                 ednsHandler,
		CIDRMatcher:          cidrMatcher,
		BuildMsg:             buildMsg,
		Cache:                cacheStore,
		DNSSECEnforce:        cfg.Server.Features.DNSSECEnforce,
		AddressFamily:        cfg.Server.Features.AddressFamily,
		DelegationMaxEntries: cfg.Server.Features.Cache.Delegation.Limit.Mem,
		StateStore:           delegationNS,
		Ctx:                  backgroundCtx,
	})
	if err != nil {
		return nil, fmt.Errorf("create resolver: %w", err)
	}
	r.ConfigureServers(cfg.Upstream)
	return r, nil
}

// makeFlushFunc returns a closure that calls op() and formats the result as a
// single-element []string suitable for DynamicContent in CHAOS zone rules.
func makeFlushFunc(op func() (int64, error), verb string) func(net.IP) []string {
	return func(net.IP) []string {
		n, err := op()
		if err != nil {
			return []string{fmt.Sprintf("error=%v", err)}
		}
		return []string{fmt.Sprintf("%s=%d", verb, n)}
	}
}

// zoneDynamicContent is the CHAOS control-endpoint registry: canonical
// rule name → content function.  Adding an endpoint = one map entry.  The
// keys canonicalize the FULL rule name (brand fragment + endpoint) — a
// double dot from concatenating a canonicalized fragment with a dotted
// suffix would silently never match.
func zoneDynamicContent(store cache.Store, resetDNSCrypt func() error) map[string]func(net.IP) []string {
	key := func(endpoint string) string {
		return dnsutil.Canonical(config.DefaultProjectName + "." + endpoint)
	}
	return map[string]func(net.IP) []string{
		key("stats"):          func(net.IP) []string { return store.Stats() },
		key("stats.rcode"):    func(net.IP) []string { return store.StatsRcode() },
		key("whoami"):         whoamiContent,
		key("cache.clear"):    makeFlushFunc(func() (int64, error) { return store.FlushDB("cache") }, "flushed"),
		key("stats.clear"):    makeFlushFunc(func() (int64, error) { return store.FlushDB("stats") }, "reset"),
		key("latency.clear"):  makeFlushFunc(func() (int64, error) { return store.FlushDB("latency") }, "flushed"),
		key("querylog.clear"): makeFlushFunc(func() (int64, error) { return store.FlushDB("querylog") }, "flushed"),
		key("dnscrypt.clear"): resetDNSCryptContent(resetDNSCrypt),
		// No delegation flush endpoint: the cache store does not own the
		// delegation cache.
	}
}

// whoamiContent answers the CHAOS whoami endpoint with the client's address.
func whoamiContent(clientIP net.IP) []string {
	if clientIP == nil {
		return nil
	}
	return []string{clientIP.String()}
}

// resetDNSCryptContent answers the DNSCrypt key-reset endpoint; the
// callback is resolved lazily because the DNSCrypt server is constructed
// after the zone rules are wired (nil = DNSCrypt not enabled).
func resetDNSCryptContent(reset func() error) func(net.IP) []string {
	return func(net.IP) []string {
		if reset == nil {
			return []string{"error=dnscrypt not enabled"}
		}
		if err := reset(); err != nil {
			return []string{fmt.Sprintf("error=%v", err)}
		}
		return []string{"reset=1"}
	}
}

// wireZoneDynamicContent assigns dynamic content functions to zone rules
// that reference the registry names.
func wireZoneDynamicContent(store cache.Store, rules []config.ZoneRule, resetDNSCrypt func() error) {
	registry := zoneDynamicContent(store, resetDNSCrypt)
	for i := range rules {
		// Canonicalize the rule name: zone.LoadRules stores canonical names,
		// but the raw config rule may carry case variants or omit the
		// trailing dot — an exact-string match silently never wires the
		// dynamic function.
		if content, ok := registry[dnsutil.Canonical(rules[i].Name)]; ok {
			rules[i].DynamicContent = content
		}
	}
}

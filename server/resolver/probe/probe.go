// Package probe provides A/AAAA latency probing and record reordering for
// optimized client connectivity.
package probe

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/latency"
	"zjdns/internal/log"
	"zjdns/internal/pending"

	"codeberg.org/miekg/dns"
)

// CacheSetter is the interface for updating latency measurements in the
// cache after probing.
type CacheSetter interface {
	Set(qname string, qtype, qclass uint16, ecs *edns.ECSOption, answer, authority, additional []dns.RR, validated bool, rcode uint16)
	UpdateLatency(ip string, latencyMS int)
	UpdateLatencyBatch(values map[string]int)
	LatencyLastProbe(ip string) (int64, bool)
}

// Prober measures network latency to resolved IP addresses and reorders A/AAAA
// records in the cache to prioritize faster endpoints.
type Prober struct {
	cache   CacheSetter
	bgGroup func(func() error)
	bgCtx   context.Context
	engine  *latency.Prober
	pending *pending.Group[probeKey]
	// rounds bounds concurrent probe rounds (not individual probes — the
	// engine's semaphore does that). Rounds are a best-effort optimization:
	// when the cap is hit the probe is dropped, not queued — queued rounds
	// under a distinct-qname flood grow without bound (goroutine per call
	// blocked on the engine semaphore).
	rounds chan struct{}
}

// probeKey identifies a unique in-flight latency probe.
type probeKey struct {
	qname string
	qtype uint16
}

var (
	// nsPending deduplicates concurrent ProbeNSAddrs calls by sorted IP set.
	// It is deliberately global — NS latency probing is naturally cross-query
	// (the same authoritative nameservers serve many domains), so sharing a
	// single singleflight group across all Prober instances is correct behaviour.
	nsPending = pending.NewGroup[string]()

	// nsProber is the process-wide NS probe engine.  NS probes are
	// cross-query by nature, so one engine shares the global
	// DefaultMaxProbes semaphore across every ProbeNSAddrs call — a
	// per-call engine let each distinct NS set run a full probe budget and
	// oversubscribe the network.
	nsProberOnce sync.Once
	nsProber     *latency.Prober
)

// ProbeOneUpstream is the measurement seam — a package var so tests can
// substitute the prober without touching the spawn discipline.
//
//nolint:gochecknoglobals // cross-query singleflight + shared probe engine: intentional globals
var ProbeOneUpstream = func(ctx context.Context, ip net.IP) (time.Duration, bool) {
	return sharedNSProber().ProbeIPLatency(ctx, ip)
}

func sharedNSProber() *latency.Prober {
	nsProberOnce.Do(func() {
		nsProber = latency.New(defaultNSProbeSteps(), context.Background())
	})
	return nsProber
}

// New creates a new Prober with the given cache setter, background group
// executor, context, and probe configuration steps.
func New(cache CacheSetter, bgGroup func(func() error), bgCtx context.Context, steps []config.LatencyProbeStep) *Prober {
	return &Prober{
		cache:   cache,
		bgGroup: bgGroup,
		bgCtx:   bgCtx,
		engine:  latency.New(steps, bgCtx),
		pending: pending.NewGroup[probeKey](),
		rounds:  make(chan struct{}, config.DefaultLatencyProbeMaxRounds),
	}
}

// --- Prober exported methods ---

// Close releases resources held by the prober (HTTP/3 QUIC connections).
func (p *Prober) Close() {
	if p != nil && p.engine != nil {
		p.engine.Close()
	}
}

// Start initiates a background latency probe for A/AAAA records when multiple
// addresses exist. If probing finds a faster ordering, the cache is updated.
func (p *Prober) Start(qname string, qtype uint16, answer, authority, additional []dns.RR, validated bool, ecsResponse *edns.ECSOption) {
	if p == nil || p.engine == nil {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s because latency_probe is not configured", qname)
		}
		return
	}
	if qtype != dns.TypeA && qtype != dns.TypeAAAA {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s because query type is not A/AAAA", qname)
		}
		return
	}
	if len(answer) <= 1 {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s because answer length <= 1", qname)
		}
		return
	}

	// Only public addresses are measured — ranking needs two of them.
	probeable := probeableRecords(answer)
	if len(probeable) <= 1 {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s: %d public A/AAAA record(s), ranking needs two", qname, len(probeable))
		}
		return
	}

	// Skip if all IPs in the answer were recently probed. Each IP is checked
	// individually — CDN IPs shared across domains are deduped globally.
	now := log.NowUnix()
	allRecent := true
	for _, rr := range probeable {
		ip, ok := zdnsutil.ExtractIPString(rr)
		if !ok {
			continue
		}
		lastProbe, ok := p.cache.LatencyLastProbe(ip)
		if !ok || now-lastProbe >= int64(config.DefaultLatencyProbeMinInterval) {
			allRecent = false
			break
		}
	}
	if allRecent {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s (all IPs recently probed)", qname)
		}
		return
	}

	key := probeKey{qname: qname, qtype: qtype}
	if !p.pending.Start(key) {
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s — already in flight", qname)
		}
		return
	}

	select {
	case p.rounds <- struct{}{}:
	default:
		// Round cap hit — drop (best-effort optimization, never queue).
		p.pending.Done(key)
		if log.IsDebug() {
			log.Debugf("LATENCY: probe skipped for %s — round cap reached", qname)
		}
		return
	}

	if log.IsDebug() {
		log.Debugf("LATENCY: starting background latency probe for %s", qname)
	}

	p.bgGroup(func() error {
		defer func() { <-p.rounds }()
		defer p.pending.Done(key)
		defer zdnsutil.HandlePanic("latency probe")
		if err := p.probeAndReorder(p.bgCtx, qname, probeable); err != nil {
			if log.IsDebug() {
				log.Debugf("LATENCY: background probe failed for %s: %v", qname, err)
			}
		}
		return nil
	})
}

// --- Prober unexported methods ---

// probeableIP reports whether a latency measurement to ip ranks anything
// for a client: only public unicast addresses are probed, on both probe
// paths (answer records and NS addresses).  Loopback, RFC 1918 / ULA,
// link-local, multicast, unspecified and the special-use ranges
// (documentation, benchmarking, shared address space, reserved) are
// skipped — the resolver's vantage of a private address says nothing about
// the client's, and an answer or delegation naming such an address must
// never aim the probe steps (ICMP, TCP connects, HTTP) at the resolver's
// own network.  The special-use table is the relay gate's
// (config.IsSpecialUseRelayTarget), so the two cannot drift.
func probeableIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLoopback() || addr.IsPrivate() {
		return false
	}
	return !config.IsSpecialUseRelayTarget(addr)
}

// probeableRecords returns the A/AAAA records of answer whose address
// probeableIP admits, in answer order.
func probeableRecords(answer []dns.RR) []dns.RR {
	probeable := make([]dns.RR, 0, len(answer))
	for _, rr := range answer {
		if ip := zdnsutil.ExtractIP(rr); ip != nil && probeableIP(ip) {
			probeable = append(probeable, rr)
		}
	}
	return probeable
}

func (p *Prober) probeAndReorder(ctx context.Context, qname string, answer []dns.RR) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if log.IsDebug() {
		log.Debugf("LATENCY: performing latency probe for %s", qname)
	}

	// Extract IPs from A/AAAA records.
	ips := make([]net.IP, 0, len(answer))
	for _, rr := range answer {
		if ip := zdnsutil.ExtractIP(rr); ip != nil {
			ips = append(ips, ip)
		}
	}
	if len(ips) <= 1 {
		if log.IsDebug() {
			log.Debugf("LATENCY: no multiple probeable IPs for %s", qname)
		}
		return nil
	}

	_, latencies := p.engine.ProbeIPsLatency(ctx, ips)
	if len(latencies) == 0 {
		if log.IsDebug() {
			log.Debugf("LATENCY: all probes failed for %s", qname)
		}
		return nil
	}

	// One batched update — a single generation bump keeps the per-entry
	// sorted-wire caches of unrelated domains valid across this probe round.
	p.cache.UpdateLatencyBatch(latencies)
	if log.IsDebug() {
		log.Debugf("LATENCY: updated %d latency values for %s", len(latencies), qname)
	}
	return nil
}

// --- NS probe helpers ---

// TryProbeNSAddrs performs lightweight synchronous pre-checks to decide
// whether a background latency probe is worth spawning.  It filters out
// single-address sets, all-non-public IPs, and IPs that were all recently
// probed — the most common reasons a ProbeNSAddrs goroutine would exit
// immediately.  Callers should only spawn a goroutine when this returns true.
//
// The nsPending singleflight dedup is still handled inside ProbeNSAddrs;
// this gate only eliminates obviously-wasted goroutine spawns.
func TryProbeNSAddrs(cache CacheSetter, addrs []string) bool {
	if cache == nil || len(addrs) <= 1 {
		return false
	}

	// A single unprobed public address is enough: among already-probed
	// siblings it still needs a measurement to be ranked instead of sitting
	// unprobed at the end of the latency-sorted list.
	now := log.NowUnix()
	for _, addr := range addrs {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !probeableIP(ip) {
			continue
		}
		lastProbe, ok := cache.LatencyLastProbe(ip.String())
		if !ok || now-lastProbe >= int64(config.DefaultLatencyProbeMinInterval) {
			return true
		}
	}
	return false
}

// ProbeNSAddrs probes the given "ip:port" addresses and stores latency values
// in ip_latency. Does NOT write cache entries — the caller is responsible for
// that. Used by the resolver for NS/Root addresses.
func ProbeNSAddrs(ctx context.Context, cache CacheSetter, addrs []string) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cache == nil || len(addrs) <= 1 {
		return
	}

	// Extract public IPs. Latency is per-IP, not per-domain, so we only
	// need the IP list — no qtype tracking required.
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !probeableIP(ip) {
			continue
		}
		ips = append(ips, ip)
	}
	if len(ips) <= 1 {
		return
	}

	// Skip IPs that were recently probed.
	now := log.NowUnix()
	needProbe := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		lastProbe, ok := cache.LatencyLastProbe(ip.String())
		if !ok || now-lastProbe >= int64(config.DefaultLatencyProbeMinInterval) {
			needProbe = append(needProbe, ip)
		}
	}
	if len(needProbe) == 0 {
		return
	}

	// Deduplicate concurrent probes of the same IP set (e.g. root/TLD NS).
	key := buildNSProbeKey(needProbe)
	if !nsPending.Start(key) {
		return
	}
	defer nsPending.Done(key)

	ctx, cancel := context.WithTimeout(ctx, config.DefaultNSProbeTimeout)
	defer cancel()
	if len(needProbe) == 1 {
		// ProbeIPsLatency returns early for one IP (reordering one address
		// is a no-op), but this address still needs a measurement to be
		// ranked against its already-probed siblings.
		ip := needProbe[0]
		if d, ok := sharedNSProber().ProbeIPLatency(ctx, ip); ok {
			cache.UpdateLatency(ip.String(), int(d/time.Millisecond))
		}
		return
	}
	_, latencies := sharedNSProber().ProbeIPsLatency(ctx, needProbe)
	if len(latencies) == 0 {
		return
	}
	cache.UpdateLatencyBatch(latencies)
}

// defaultNSProbeSteps returns the default probe steps for NS/Root latency
// probing (DNS-over-UDP:53 → DNS-over-TCP:53).
//
// No ping step: the chain stops at the first success, and most public
// authoritative NS servers answer ICMP — a ping hit would always short-circuit
// the DNS measurement, which is exactly the latency the resolver experiences.
func defaultNSProbeSteps() []config.LatencyProbeStep {
	return []config.LatencyProbeStep{
		{Protocol: config.ProtoDNS, Port: config.DefaultProbePortDNS, Timeout: config.DefaultNSProbeStepTimeoutMS},
		{Protocol: config.ProtoDNSTCP, Port: config.DefaultProbePortDNS, Timeout: config.DefaultNSProbeStepTimeoutMS},
	}
}

// buildNSProbeKey returns a deterministic string key from a sorted IP list.
func buildNSProbeKey(ips []net.IP) string {
	strs := make([]string, len(ips))
	for i, ip := range ips {
		strs[i] = ip.String()
	}
	slices.Sort(strs)
	return strings.Join(strs, ",")
}

// ProbeUpstreamAddrs measures the configured upstream servers' addresses
// into ip_latency.  The forward hedge's latency-ranked launch reads
// ip_latency (planHedge), but no writer ever measured an upstream: a
// pure-forward deployment silently degraded the ranking to rotation while
// the hedge hold still delayed wave-2 primaries.  One spawn per
// ConfigureServers call; per-IP recency gating reuses the NS probe window.
func ProbeUpstreamAddrs(ctx context.Context, cache CacheSetter, addrs []string) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cache == nil || len(addrs) <= 1 {
		// One address needs no ranking — probing it would be a measurement
		// with no consumer.
		return
	}
	now := log.NowUnix()
	var needProbe []net.IP
	for _, addr := range addrs {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !probeableIP(ip) {
			continue
		}
		if last, ok := cache.LatencyLastProbe(ip.String()); !ok || now-last >= int64(config.DefaultLatencyProbeMinInterval) {
			needProbe = append(needProbe, ip)
		}
	}
	if len(needProbe) <= 1 {
		return
	}
	// Deduplicate concurrent probes of the same set (shared with the NS path).
	key := buildNSProbeKey(needProbe)
	if !nsPending.Start(key) {
		return
	}
	defer nsPending.Done(key)
	ctx, cancel := context.WithTimeout(ctx, config.DefaultNSProbeTimeout)
	defer cancel()
	for _, ip := range needProbe {
		if d, ok := ProbeOneUpstream(ctx, ip); ok {
			cache.UpdateLatency(ip.String(), int(d/time.Millisecond))
		}
	}
}

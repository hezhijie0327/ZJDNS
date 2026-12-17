// DNS protocol behaviour defaults: query/connection timeouts, defense
// mechanisms, protocol limits, DNSSEC, latency probes, and DNSCrypt.
package config

import "time"

// =============================================================================
// Cache & TTL — cache sizing, TTL, serve-stale, and prefetch parameters.
// =============================================================================

const (
	// Defaults tuned for small-memory devices (64–128 MB): the hot tier
	// stays under ~3 MB and the spill index (≈100 B per disk record) under
	// ~4 MB at full caps.
	DefaultMaxCacheEntries      = 2000
	DefaultMaxLatencyEntries    = 1000 // per-IP latency table bound
	DefaultMaxDelegationEntries = 2000 // zone-cut delegation cache bound

	// Spill tier defaults (second-tier disk caps, in entries).
	DefaultSpillCacheEntries      = 20000
	DefaultSpillLatencyEntries    = 5000
	DefaultSpillDelegationEntries = 20000

	DefaultTTL         = 10
	DefaultStaleTTL    = 30
	DefaultStaleMaxAge = 3 * 86400 // seconds — RFC 8767 §5: stale retention window (1–3 days recommended)

	// DefaultSpecialDomainTTL is the TTL of the RFC 6761 §6.3 localhost
	// loopback answers — protocol-defined data that never changes.
	DefaultSpecialDomainTTL = 86400

	// DefaultMaxCacheableTTL caps the TTL of incoming records per RFC 8767 §4.
	DefaultMaxCacheableTTL = 7 * 86400 // RFC 8767 §4: SHOULD cap at 604800 seconds (7 days)

	// DefaultCompressionThreshold is the minimum wire-format size in bytes
	// below which zstd compression is skipped.  Empirical benchmark data:
	//   < 100B: compression often expands (129% @ 45B) — pure overhead
	//   100-200B: marginal savings (73% @ 93B) — not worth 1.2µs decompress
	//   > 200B: good savings (42% @ 206B) — decompress cost amortised
	// 256 is chosen as a round number that excludes all simple A/AAAA
	// responses while including DNSSEC-signed and large answer sets.
	DefaultCompressionThreshold = 256

	DefaultPrefetchThresholdPercent  = 10
	DefaultServeExpiredClientTimeout = 600 * time.Millisecond // short client wait before serving stale (RFC 8767 stale-answer-ttl concept)
	DefaultPrefetchThrottleInterval  = 3 * time.Second

	// DefaultPrefetchCooldownMaxEntries caps the PrefetchCooldown map size.
	// When exceeded, the oldest half of entries are evicted to prevent
	// unbounded growth under sustained diverse-query load.
	DefaultPrefetchCooldownMaxEntries = 10000

	// DefaultCacheSnapshotInterval is the periodic cache snapshot ticker
	// (used only when features.cache.state_file is configured).
	DefaultCacheSnapshotInterval = 5 * time.Minute

	// RFC 8198 aggressive negative caching (validated NSEC/NSEC3 synthesis).
	// DefaultAggressiveNegativeTTL caps how long a denial range may answer
	// without an upstream round trip — §5.4 recommends the RFC 2308 §5
	// 3-hour suggestion, because a name registered inside an aggressively
	// served range only becomes resolvable after the negative TTL expires.
	DefaultAggressiveNegativeTTL = 10800
	// DefaultAggressiveNSECZones bounds the number of per-zone denial tables
	// (LRU-style eviction of the least recently fed zone).
	DefaultAggressiveNSECZones = 512
	// DefaultAggressiveNSECRangePerZone bounds the indexed intervals per zone
	// table (oldest-canonical trim on overflow).
	DefaultAggressiveNSECRangePerZone = 1024
	// DefaultAggressiveNSEC3MaxHashes caps the NSEC3 SHA-1 hash evaluations per
	// aggressive-synthesis lookup so deeply-nested random queries against a
	// high-iteration NSEC3 zone fall back instead of exhausting CPU.
	DefaultAggressiveNSEC3MaxHashes = 16

	// DefaultMaxNXDOMAINEntries bounds the RFC 8020 NXDOMAIN-cut name index
	// (denied names whose subtree is answered NXDOMAIN without resolution).
	DefaultMaxNXDOMAINEntries = 4096
)

// =============================================================================
// DNS Timeouts — per-query and resolution timeouts.
// =============================================================================

const (
	// Single DNS query / dial / per-message I/O budget. Engineering default
	// (RFC 8767 defines no query timeout).
	DefaultDNSQueryTimeout = 9 * time.Second

	// DefaultRecursiveQueryTimeout bounds each authority query in the
	// recursive walk.  Authorities answer in well under a second; 9s (the
	// forwarding timeout) made a failing authority stall the whole walk —
	// the fan-out cancels on the first success, but when every NS fails the
	// walk waited out the full timeout.  3s fails fast and moves on.
	DefaultRecursiveQueryTimeout = 3 * time.Second

	// DefaultNSAddrFmtTTL and DefaultNSAddrFmtCacheSize bound the resolver's
	// memoized NS-address "ip:port" strings (Recursive.nsAddrFmt).  30s is
	// far inside the underlying records' stale window, so a memoized set is
	// never staler than what serve-stale would legitimately hand out.
	DefaultNSAddrFmtTTL       = 30 * time.Second
	DefaultNSAddrFmtCacheSize = 4096

	// DefaultDNAMECacheSize bounds the resolver's cache of validated DNAME
	// RRsets (Recursive.dnames) used for RFC 6672 §3.4.1 step 1 synthesis —
	// chain steps redirected by a previously seen DNAME when the current
	// answer carries none.  Entries live at most their own capped TTL; the
	// bound is the resource-exhaustion guard only.
	DefaultDNAMECacheSize = 1024

	// DefaultNSAddrFlightTimeout is the intrinsic wall-clock budget of every
	// NS-address flight leader (resolveNSAddrFlight).  Leadership is sticky
	// and runs under the FIRST caller's context, so a leader started by a
	// long-budget caller keeps walking after every follower moved on —
	// through cross-zone NS cycles (huaweicloud-dns.cn ↔
	// hwclouds-dns.net/.com) that wedge until the leader's own ctx expires.
	// Composes with the caller's budget (whichever deadline is earlier) so a
	// shorter caller budget still cuts the flight.
	//
	// 2s covers a legitimate out-of-bailiwick NS walk (a TLD referral plus
	// the authoritative answer — two RTTs at a 300ms RTT) under the defense
	// pipeline's collect window and TCP upgrade, which a 1s budget cut; the
	// bound still ends the cross-zone cycles above at 2s instead of the
	// caller's deadline.
	DefaultNSAddrFlightTimeout = 2 * time.Second

	// Recursive fan-out batching: race the latency-ranked first batch
	// immediately, widen to all authorities after the delay; widening is
	// timer-driven so slow batch members never hold slots.
	DefaultFanoutFirstBatch = 6

	// DefaultInfraFanoutFirstBatch is the first-batch size for narrow
	// (infrastructure-walk) fan-outs: NS-address resolution queries against
	// root/TLD servers, which answer from any racer — extra candidates were
	// measured as cancel-and-dial churn dominating syscall volume under
	// recursive load.
	DefaultInfraFanoutFirstBatch = 3

	DefaultFanoutWidenDelay = 75 * time.Millisecond

	// DefaultInfraFanoutWidenDelay is the widen delay for narrow fan-outs.
	// They widen much later than data queries: against root/TLD server sets
	// the 75ms data delay fired constantly (the churn above), but widening
	// never at all let a blackholed latency-ranked first batch pin NS-address
	// resolution to the full DefaultRecursiveQueryTimeout.  The longer delay
	// fires only when the whole first batch has been silent — the failure
	// case it exists for — and a first-batch win still cancels it.
	DefaultInfraFanoutWidenDelay = 500 * time.Millisecond

	// DefaultFanoutDrainWait bounds how long a canceled NS fan-out waits
	// for its canceled workers before the final result drain.  Workers
	// unwind under the canceled queryCtx; waiting for the errgroup (or this
	// bound) lets a response already in hand land in the buffer before the
	// drain instead of racing it.
	DefaultFanoutDrainWait = 100 * time.Millisecond

	// RFC 9520 negative caching of resolution failures.  §3.2: failures MUST
	// be cached at least 1s and MUST NOT be cached longer than 5 minutes;
	// SHOULD grow the TTL with persistent failures (exponential backoff) and
	// bound the cache memory (LRU capacity).
	DefaultResolutionFailureTTL     = 5 * time.Second // first-failure TTL (RFC 9520 §3.2 example)
	DefaultResolutionFailureMaxTTL  = 5 * time.Minute // hard cap (RFC 9520 §3.2 / RFC 2308)
	DefaultResolutionFailureMaxStep = 7               // shift cap — 5s<<7 already exceeds the 5min cap
	DefaultResolutionFailureCache   = 4096            // LRU capacity (resource-exhaustion bound, §5)

	// Delegation refresh-ahead: once a cached zone-cut delegation enters the
	// last 1/DefaultDelegationRefreshFraction of its TTL, one background
	// NS-type walk re-derives the NS RRset, addresses and DS chain, and
	// re-stores the entry — without it, expiry was a latency cliff: the next
	// query paid the full cold re-walk from the deepest ancestor.  Stale
	// delegations are never served; the walk only pre-warms the replacement.
	DefaultDelegationRefreshFraction    = 4               // refresh inside the last quarter of the TTL
	DefaultDelegationRefreshTimeout     = 5 * time.Second // per refresh walk
	DefaultDelegationRefreshMaxInflight = 4               // global refresh cap (refresh storms)

	// DefaultPoisonProbeTimeout bounds the TLD hijack probe query.
	// The probe detects GFW-injected A/AAAA records at the delegation
	// level before the authoritative query.  A bare UDP probe either
	// answers in a few hundred ms or is dropped — 1s bounds the stall
	// while the concurrent fan-out (DefaultPoisonProbeServers) covers
	// single-server drops.
	DefaultPoisonProbeTimeout = 1 * time.Second

	// DefaultPoisonProbeGrace bounds how long probeTLDForPoison waits for
	// straggling TLD probes after the first clean TLD reply arrives.  On-path
	// injection arrives within tens of ms; without a grace cap, one dropped
	// TLD server pins clean queries to the full DefaultPoisonProbeTimeout.
	DefaultPoisonProbeGrace = 150 * time.Millisecond

	// DefaultPoisonProbeServers is how many TLD servers the hijack probe
	// queries concurrently so one slow server does not set the probe latency.
	DefaultPoisonProbeServers = 3

	// DefaultNXDOMAINDeferralWindow bounds how long an all-NXDOMAIN fan-out
	// waits for a real NOERROR to race a (possibly injected) NXDOMAIN after
	// the first NXDOMAIN arrives.  Corroboration shortens the wait: a second
	// independent NXDOMAIN vote serves immediately without burning the rest
	// of the window, so the full window is paid only by a LONE vote with the
	// other upstreams still silent — exactly the injected-NXDOMAIN shape.
	// The recursive walk's poisonguard verdict + TCP fallback still gate
	// poisoned responses; forwarding spoofguard covers the A/AAAA injection
	// case.
	DefaultNXDOMAINDeferralWindow = 150 * time.Millisecond

	// DefaultNXDOMAINCorroborationVotes is the NXDOMAIN vote count that
	// serves the collected NXDOMAIN immediately, skipping the remainder of
	// DefaultNXDOMAINDeferralWindow.  Two independent upstreams agreeing on
	// NXDOMAIN mirror spoofguard's identical-repeat confirm discipline.
	DefaultNXDOMAINCorroborationVotes = 2

	// DefaultFallbackTimeout is the adoption gate for fallback upstreams
	// (UpstreamServer.Fallback): every upstream races from t=0, but a
	// fallback result is only served when no primary has answered within
	// this window.  After adoption the primaries keep running in the
	// background and the first usable result fills the cache.  500ms
	// mirrors DefaultServeExpiredClientTimeout's order of magnitude:
	// healthy recursive primaries answer well inside it, while slow or
	// blocked primaries hand over to the fallback promptly.
	DefaultFallbackTimeout = 500 * time.Millisecond

	// DefaultUpstreamHedgeFirstWave is how many latency-ranked primaries
	// query immediately in the forwarding fan-out; further primaries are
	// held for DefaultUpstreamHedgeDelay (hedged launch).  2 keeps the
	// typical 2-upstream configuration at today's fire-everything behavior
	// while 3+ upstream fleets stop paying N× outbound queries per miss.
	DefaultUpstreamHedgeFirstWave = 2

	// DefaultUpstreamHedgeDelay is the hold before a hedged primary queries.
	// Short enough to bound the tail when the first wave is slow, long
	// enough that a healthy first wave answers inside it and the held
	// outbound queries are saved outright; a fully exited first wave (dead
	// wave) fires the held wave early.  Mirrors the recursive walk's widen
	// cadence order of magnitude (75ms).
	DefaultUpstreamHedgeDelay = 50 * time.Millisecond

	DefaultRecursiveResolveTimeout = 30 * time.Second // full recursive resolution

	// DefaultUDPRetransmitInterval is the silence window before a pooled UDP
	// query retransmits the same datagram (same ID — the response still
	// matches the in-flight key).  A single lost packet must not consume the
	// whole context deadline; one retransmit converts it to a ~1s penalty
	// (RFC 1035 §4.2.1).
	DefaultUDPRetransmitInterval = 1 * time.Second

	// DefaultUDPRetransmitCount bounds retransmissions per pooled UDP query
	// (total attempts = count + 1).  After the last retransmit the query
	// waits out the remaining deadline for any late response.
	DefaultUDPRetransmitCount = 2
)

// =============================================================================
// Connection Timeouts — idle timeouts and keepalive for long-lived connections.
// =============================================================================

const (
	DefaultHTTPIdleConnTimeout   = 5 * time.Minute  // HTTP transport idle connection
	DefaultQUICKeepAlive         = 20 * time.Second // QUIC keep-alive period
	DefaultQUICClientIdleTimeout = 60 * time.Second // client QUIC idle (must exceed KeepAlive)

	// DefaultQUICStreamOpenTimeout bounds how long OpenStreamSync may wait
	// for the server's MAX_STREAMS frame.  RFC 9250 is one stream per query;
	// when the server's stream quota is exhausted, quic-go blocks until the
	// stream closes and the server replenishes the quota — which trails
	// behind a 25ms ACK delay.  Waiting the full query timeout stalls the
	// pipeline; a short budget treats "slow stream open" as an exhausted
	// connection and the pool dials a fresh one (0-RTT resumption).
	DefaultQUICStreamOpenTimeout = 100 * time.Millisecond
	DefaultQUICServerIdleTimeout = 30 * time.Second // server QUIC idle (RFC 9000 default)
	DefaultTCPPoolIdleTimeout    = 60 * time.Second // TCP/DoT pool connection idle (handshake cost justifies a longer hold)
	// DefaultTCPReuseProbeTimeout bounds the background probe that
	// classifies a server's TCP connection reuse — a second query on the
	// fresh connection that just answered one.  Generous on purpose: the
	// probe delays no client query, it only decides whether later queries
	// to the address may take the pooled (RFC 7766 pipelined) path.
	DefaultTCPReuseProbeTimeout = 5 * time.Second
	// DefaultTCPReuseStateCacheSize bounds the per-address reuse
	// classifications.  In recursive mode the keys are every authority
	// address the walk touches; an evicted address is simply probed again.
	DefaultTCPReuseStateCacheSize = 4096
	// DefaultTCPReuseDowngradeAfter is the number of consecutive pooled
	// exchange failures before a reuseOK classification is downgraded back
	// to reuseUnknown (fresh connection per query + re-probe).  The
	// classification is learned from one probe; a server whose behaviour
	// changes later would otherwise keep every query parked on the stalled
	// pooled connection until its deadline.
	DefaultTCPReuseDowngradeAfter = 3
	// DefaultUDPPoolIdleTimeout is the idle-reap window for pooled UDP
	// sockets.  UDP dialing is a bare connect(2) — no handshake — so
	// reconnecting is cheap and retaining idle sockets is pure cost: each
	// conn pins a 64KB read buffer plus a socket/FD.  The recursive resolver
	// and plain forwarders share this pool and can hold one socket per
	// destination address (root/TLD/authoritative + forwarding upstreams);
	// a 30s window keeps the working set small between query bursts while
	// avoiding churn for TTL-driven re-queries of the same authorities.
	DefaultUDPPoolIdleTimeout   = 30 * time.Second
	DefaultTLSHandshakeTimeout  = 10 * time.Second  // pre-handshake bound for DoT (an idle-connect flood must not hold shared errgroup slots)
	DefaultDTLSHandshakeTimeout = 2 * time.Second   // DTLS/DTLCP handshake bound — pion/gotlcp handshake races must fail fast for the caller's fallback to recover
	DefaultTCPKeepAlivePeriod   = 30 * time.Second  // TCP keep-alive probe interval
	DefaultTCPIdleTimeout       = 120 * time.Second // RFC 7766 §6.2.3: plain TCP server idle timeout

	DefaultHTTPServerIdleTimeout  = 60 * time.Second // HTTP keep-alive idle
	DefaultHTTPServerWriteTimeout = 10 * time.Second // HTTP response write
	DefaultHTTPReadHeaderTimeout  = 5 * time.Second  // HTTP header read (Slowloris protection)

	DefaultDTLSIdleTimeout = 30 * time.Second // DTLS idle timeout (RFC 8094 §3.3)

	// DefaultPMTU is the assumed path MTU when the actual value is unknown
	// (RFC 8094 §5).  Safe DNS payload = PMTU − DTLSDNSOverhead − DNSFramePrefixLen.
	DefaultPMTU     = 1280 // IPv6 minimum MTU
	DTLSDNSOverhead = 59   // UDP(8) + DTLS body(~13) + MAC(~16) + IP min(20) + margin(2)
)

// =============================================================================
// Defense — anti-pollution defaults.
// =============================================================================

const (
	DefaultSpoofguardCollectWindow = 500 * time.Millisecond // silence window before returning best EDNS candidate
	// DefaultSpoofguardSingleWindow is the silence window when only one
	// datagram arrived — nothing to compare, so the full window would be
	// pure wait (authorities answer once).  Multi-packet scenarios keep
	// the full window for comparison; injected domains are gated upstream
	// by the TLD poison probe + poisonguard verdict.
	DefaultSpoofguardSingleWindow = 150 * time.Millisecond
	// DefaultSpoofguardPostFakeWindow is the shortened silence window once a
	// sole EDNS candidate arrives at least DefaultSpoofguardRemoteGap after an
	// earlier bare non-EDNS fake (near-path injector already fired; the later
	// EDNS reply is the real remote authority).  Back-to-back decoy+fake
	// pairs (< RemoteGap) still pay the full DefaultSpoofguardSingleWindow.
	DefaultSpoofguardPostFakeWindow = 30 * time.Millisecond
	// DefaultSpoofguardRemoteSingleWindow is the shortened silence window for
	// a sole clean EDNS response arriving past DefaultSpoofguardRemoteRTT
	// (no near-path injection arrived during the opening RTT window).
	DefaultSpoofguardRemoteSingleWindow = 50 * time.Millisecond
	// DefaultSpoofguardRemoteGap / DefaultSpoofguardRemoteRTT distinguish
	// near-path on-path injections (tens of ms) from remote authorities.
	DefaultSpoofguardRemoteGap = 50 * time.Millisecond
	DefaultSpoofguardRemoteRTT = 80 * time.Millisecond
	// DefaultSpoofguardFastRetransmit triggers one early same-ID retransmit
	// inside a collect round when only untrusted bare non-EDNS fakes or
	// HopGuard-rejected packets have arrived — recovering a dropped overseas
	// real reply in ~420ms instead of burning the 500ms window or 1s retransmit.
	DefaultSpoofguardFastRetransmit = 250 * time.Millisecond
	DefaultSpoofguardPollInterval   = 100 * time.Millisecond // per-read poll interval
	// DefaultSpoofguardConfirmRounds bounds the pure-UDP re-query
	// confirmation for an ambiguous single-answer non-EDNS response: a
	// matching repeat (same answer records) confirms it as the real server's
	// response, since GFW fakes vary per packet while the real answer is
	// deterministic.  Re-queries stop after this many rounds or at the query
	// deadline — an unconfirmed ambiguous response is never served.
	DefaultSpoofguardConfirmRounds     = 3
	DefaultSplitguardMaxSegSize        = 4                      // max bytes per TCP segment (random [1,N] to avoid fingerprinting)
	DefaultQUICSecondQueryProbeTimeout = 100 * time.Millisecond // DoQ: probe for a second query on the same stream (RFC 9250 §4.3.3)

	// DefaultCapsGuardMismatchLogEvery samples the CapsGuard (0x20)
	// echo-mismatch Debug log — the check sits on the per-query hot path
	// and a spoofing attacker can trigger it at will, so the sampled report
	// stays Debug and only every Nth mismatch logs (draft-vixie-dnsext-
	// dns0x20-00 §5.3 still wants the mismatch observable for operations).
	DefaultCapsGuardMismatchLogEvery = 100

	// DefaultECSMismatchWarnEvery samples the ECS response-mismatch Warn —
	// a consistently mismatching upstream triggers it at full query rate.
	DefaultECSMismatchWarnEvery = 100

	// DefaultECSv4Len / DefaultECSv6Len bound the ECS scope the resolver
	// caches and forwards (RFC 7871 §7.1.1, §11.1): client prefixes longer
	// than these collapse to the maximum at the cache-key and outbound
	// layers alike, so per-client variants share one cache entry.
	DefaultECSv4Len = 24
	DefaultECSv6Len = 56

	// DefaultMaxCacheEntryBytes bounds one cached entry's packed wire.
	// The cache tiers limit entry COUNT; this gate keeps anomalous upstream
	// responses (max DNS message 64KB over TCP) from inflating the memory
	// envelope far beyond the per-entry average the limits assume.
	DefaultMaxCacheEntryBytes = 16 * 1024

	// DefaultChaosDenialWarnEvery samples the destructive-CHAOS denial
	// Warn — remotely triggerable at packet rate.
	DefaultChaosDenialWarnEvery = 100
	// DefaultCapsGuardDowngradeAfter / DefaultCapsGuardRetryAfter bound the
	// per-upstream 0x20 downgrade: an authority (or an on-path attacker
	// echoing mismatched cases) can force the unrandomized retry on every
	// query, doubling outbound traffic per attempt.  After this many
	// mismatches the address skips randomisation outright for the retry
	// period — no extra query, no per-query timing signature (the echo
	// check, spoofguard collect and question-matching remain).
	DefaultCapsGuardDowngradeAfter = 8

	// DefaultCapsGuardDowngradeMapCapacity bounds the per-address 0x20
	// downgrade stat map.
	DefaultCapsGuardDowngradeMapCapacity = 1024

	// DefaultHopGuardWarnedMapCapacity bounds the per-address
	// capture-unavailable notice map.
	DefaultHopGuardWarnedMapCapacity = 512
	DefaultCapsGuardRetryAfter       = 10 * time.Minute
)

// =============================================================================
// DNS Protocol — domain limits, CNAME, recursion, QNAME minimisation, padding.
// =============================================================================

const (
	// MaxDomainLength is the presentation-form cap (RFC 1034 §3.1) — it
	// feeds the EDE classification text; the wire bound below is the one
	// the protocol enforces.
	MaxDomainLength = 253
	// MaxWireDomainLength is the wire-format bound (RFC 1035 §2.3.4): the
	// longest name a matcher must still evaluate (miekg's unpack admits
	// wire-255 names).
	MaxWireDomainLength = 255
	MaxDNSMessageSize   = 65535 // DNS wire format max message size (uint16 length prefix)
	MaxPortNumber       = 65535 // TCP/UDP max port number

	DefaultMaxCNAMEChain     = 16
	DefaultMaxRecursionDepth = 16

	// DefaultMQTypeMaxQTx is the RFC 10029 §4 QTx cap: the maximum number of
	// additional RR types a server will process per MQTYPE-Query.  Public DNS
	// expects 4; the operator-configured upstream mqtype list is itself
	// bounded by this value.
	DefaultMQTypeMaxQTx = 4

	// DefaultMQTypeResolveTimeout bounds each QTx resolution during a
	// server-side MQTYPE merge, and the walk's MQTYPE-Query fallback retry —
	// a malicious client could otherwise use the option to amplify the
	// resolver's outbound work (RFC 10029 §4).  Matches the recursive walk's
	// authority query budget (DefaultRecursiveQueryTimeout) so the combined
	// first-attempt + fallback worst case is 6s, not 8s.
	DefaultMQTypeResolveTimeout = 3 * time.Second

	DefaultQnameMinimiseCount = 10 // RFC 9156 §2.3: max QNAME minimisation iterations
	DefaultMinimiseOneLabel   = 4  // RFC 9156 §2.3: labels added one-at-a-time before proportional division

	DefaultPaddingRequestBlockSize  = 128 // RFC 8467: EDNS request padding block size
	DefaultPaddingResponseBlockSize = 468 // RFC 8467: EDNS response padding block size

	DefaultDNS64Prefix = "64:ff9b::/96" // RFC 6052 §2.1 well-known prefix

	// DefaultMaxUDPResponseSize caps UDP responses per RFC 9715 R3:
	// the recommended maximum DNS/UDP payload (MTU 1500 − IP/UDP headers,
	// allowing for tunnel overhead).  Larger responses are truncated (TC=1),
	// triggering a TCP retry.
	DefaultMaxUDPResponseSize = 1400

	// DefaultRESINFOTTL is the TTL for locally-served resolver.arpa RESINFO
	// records (RFC 9606).
	DefaultRESINFOTTL = 3600

	// DefaultHINFOTTL is the TTL for the RFC 8482 minimal ANY response
	// HINFO record.
	DefaultHINFOTTL = 3600

	FallbackClientIP = "0.0.0.0" // fallback IP when client address is nil
	DNSRootZone      = "."       // DNS root zone label
)

// =============================================================================
// DNSSEC & Security — validation, certificates, keys, and access control.
// =============================================================================

const (
	DefaultMaxNSEC3Iterations = 150 // NSEC3 iteration cap (RFC 5155 §10.3)

	// DefaultMaxDNSSECLookups and DefaultMaxDNSSECCryptoOps bound per-response
	// validation work to mitigate KeyTrap and NSEC3 CPU exhaustion
	// (CVE-2023-50387, CVE-2023-50868).
	DefaultMaxDNSSECLookups   = 100
	DefaultMaxDNSSECCryptoOps = 256

	// DefaultDSCacheMaxEntries and DefaultDSCacheMaxTTL bound the in-memory
	// verified DS / no-DS delegation cache used by forward DNSSEC chain
	// validation.
	DefaultDSCacheMaxEntries = 2048
	DefaultDSCacheMaxTTL     = 600 // seconds

	DefaultCACertValidity     = 45 * 24 * time.Hour // CA self-signed certificate lifetime
	DefaultServerCertValidity = 45 * 24 * time.Hour // server certificate lifetime
	DefaultCertExpiryWarnDays = 14                  // days before expiry to emit warning

	GroupOtherPermMask = 0o077 // TLS cert/key files must be owner-only
)

// =============================================================================
// Upstream privacy profiles (RFC 8310).
// =============================================================================

const (
	// PrivacyProfileStrict requires TLS with PKIX certificate verification
	// (RFC 8310 §6). This is the default for encrypted upstreams.
	PrivacyProfileStrict = "strict"

	// PrivacyProfileOpportunistic (RFC 8310 §5) is the only profile under
	// which skip_tls_verify is accepted.
	PrivacyProfileOpportunistic = "opportunistic"
)

// =============================================================================
// Latency Probe — probe timeouts, intervals, and default probe ports.
// =============================================================================

const (
	DefaultLatencyProbeTimeout     = 100 * time.Millisecond
	DefaultNSProbeTimeout          = 5 * time.Second // timeout for NS/root latency probing
	DefaultLatencyProbeMinInterval = 60              // min interval between probes for the same IP (seconds)
	// DefaultLatencyProbeMaxRounds caps concurrent background probe rounds.
	// Per-key dedup (qname,qtype) + the engine's probe semaphore do NOT
	// bound the number of QUEUED rounds: a flood of distinct multi-A
	// qnames each spawns a round goroutine that blocks on the engine
	// semaphore — unbounded goroutine/memory growth. Probes are a
	// best-effort optimization; a round that cannot start is dropped.
	DefaultLatencyProbeMaxRounds    = 2
	DefaultLatencyProbeSmoothFactor = 2    // EWMA smoothing factor: srtt = ((N-1)·srtt + rtt) / N (N=2 → α=1/2)
	DefaultRootCacheTTL             = 3600 // root server cache entry TTL (seconds)

	// DefaultLatencyProbeFailedStepPenalty is the bounded rank penalty for
	// each failed probe step in the ladder.  A failed step means "this probe
	// type is filtered on the path" (ICMP deprecation is ubiquitous), not
	// "the server is slow" — charging the full step timeout into the measured
	// latency ranked ICMP-blocked-but-fast servers below ICMP-lucky-but-slow
	// ones.  50ms keeps the ordering signal without letting one step timeout
	// swamp real RTT differences.
	DefaultLatencyProbeFailedStepPenalty = 50 * time.Millisecond
	DefaultDelegationLookupZones         = 16 // max ancestor zones per delegation lookup

	DefaultProbePortDNS   = 53
	DefaultProbePortHTTP  = 80
	DefaultProbePortHTTPS = 443
)

// DefaultNSProbeStepTimeoutMS is the per-step timeout (milliseconds) for
// NS-address latency probes.  500ms covers a high-RTT authoritative (a
// trans-continental anycast PoP answers in 250-300ms) that a 100ms step timed
// out and left unprobed — an unprobed address ranks last, so the
// latency-ranked first batch could miss it.  The overall round stays under
// DefaultNSProbeTimeout.
const DefaultNSProbeStepTimeoutMS = 500

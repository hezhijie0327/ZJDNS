package config

import (
	"runtime"
	"time"
)

// =============================================================================
// Ports & Paths — listener ports and HTTP endpoint paths.
// =============================================================================

const (
	DefaultUDPPort = "53" // plain DNS UDP
	DefaultTCPPort = "53" // plain DNS TCP

	DefaultDNSCryptPort = "443" // DNSCrypt (draft-denis-dprive-dnscrypt-10)

	DefaultTLSPort   = "853" // DoT (RFC 7858)
	DefaultQUICPort  = "853" // DoQ (RFC 9250)
	DefaultHTTPSPort = "443" // DoH (RFC 8484)
	DefaultHTTP3Port = "443" // DoH3
	DefaultDTLSPort  = "853" // DTLS (RFC 8094)

	DefaultTLCPPort     = "853" // TLCP (GB/T 38636-2020) DoT
	DefaultHTTPTLCPPort = "443" // TLCP (GB/T 38636-2020) DoH
	DefaultDTLCPPort    = "853" // DTLCP (GM/T 0128-2023) DoD

	DefaultODoHPort = "443" // ODoH (RFC 9230)

	DefaultPprofPort = "6060"

	DefaultQueryPath = "/dns-query"
)

// =============================================================================
// Lifecycle — shutdown and background-task timeouts.
// =============================================================================

const (
	DefaultBackgroundTimeout         = 10 * time.Second // bounded wait for background tasks
	DefaultBackgroundShutdownTimeout = 30 * time.Second // bounded wait during shutdown (matches recursive timeout)
	DefaultShutdownTimeout           = 15 * time.Second // graceful shutdown deadline

	DefaultPendingFollowerTimeout = 60 * time.Second // singleflight follower poll timeout (after leader completion)
)

// =============================================================================
// Maintenance — intervals, delays, rotation periods, and retry windows.
// =============================================================================

const (
	DefaultAcceptRetryDelay = 100 * time.Millisecond // DoT/DoQ accept retry sleep
	// DefaultPoolReapInterval is the dead-socket reap window for all upstream
	// connection pools.  Idle-recycled sockets keep pinning a read buffer plus
	// an FD and stay counted against each pool's global cap until reaped — a
	// 5-minute sweep let them starve the cap and forced eviction churn, so the
	// pool reap runs on its own short interval instead.
	DefaultPoolReapInterval = 30 * time.Second

	DefaultCookieSecretRotationInterval = 24 * time.Hour // RFC 7873 §7.1: default lifetime 1 day
	DefaultECSRefreshInterval           = 15 * time.Minute
)

// =============================================================================
// Concurrency — pool sizes, connection limits, stream caps, and rate limits.
// =============================================================================

const (
	DefaultMaxPipe  = 16 // max in-flight queries per TCP/DoT connection
	DefaultMaxConns = 8  // max connections per upstream
	// DefaultMaxPoolTotalConns bounds the live connections across ALL upstream
	// keys in one pool instance.  Recursive resolution fans out to every
	// authoritative NS address (one pool key per ip:port) plus TLD probes; a
	// small cap forced eviction of in-flight sockets, whose failed queries
	// fell through to per-query dials and re-entered the pool — a self-
	// reinforcing churn loop.  The cap is now a soft ceiling (in-flight
	// sockets are never evicted; idle sockets idle-recycle at 30s and the 30s
	// reap reclaims their slots), so 512 mostly bounds the QUIC side (each
	// connection is hundreds of KB) rather than the 16 KB-buffer UDP side:
	// 9 pool instances × 512 × 16 KB ≈ 73 MB transient worst case.
	DefaultMaxPoolTotalConns  = 512
	DefaultMaxProbes          = 16    // max concurrent latency probes
	DefaultMaxIncomingStreams = 65535 // QUIC max incoming streams (RFC 9250: one stream per query — 256 exhausted a client's stream quota in seconds, then every query waited on MAX_STREAMS behind quic-go's 25ms ACK delay)
	// DefaultHTTP3MaxIncomingStreams bounds DoH3 request streams.  DoH3
	// multiplexes many requests over one stream-pair (browsers use ~100
	// concurrent streams per connection), so the DoQ 65535 quota is
	// unnecessary here — and every accepted stream pins a handler
	// goroutine a trickle-feeding client can hold open, so the lower cap
	// bounds the slowloris surface.
	DefaultHTTP3MaxIncomingStreams = 1024
	DefaultMaxConcurrentStreams    = 64 // QUIC concurrent in-flight stream limit
	DefaultCacheRefreshConcurrency = 64 // background cache refresh goroutine cap

	// DefaultMaxRecursiveInflightQueries caps the recursive fan-out queries in
	// flight across ALL concurrent walks.  When exceeded, new fan-out queries
	// are dropped (the level fails fast instead of queueing).  Healthy load
	// sits far below the cap — it is a last-line guard against query
	// amplification (delegation loops with unreachable authorities), layered
	// under the per-(name,qtype) NS-address singleflight.
	DefaultMaxRecursiveInflightQueries = 8192

	// DefaultServerGoroutineLimit is the unified server-side concurrency
	// cap: the TLS/TLCP serverGroup, the plain-TCP/DoH LimitListener, the
	// DNSCrypt workerCap, and the QUIC connection semaphore (half of this)
	// all derive from it.  Far above realistic personal-deployment
	// concurrency (5900 QPS ≈ 32 in flight) while still bounded against
	// connection floods.  Deliberately NOT the QUIC stream limit: DNSCrypt
	// is UDP-first with no per-packet cap elsewhere — a cap in this
	// hundreds-range absorbs ordinary load without diverting saturated
	// packets into the CPU-heavy SERVFAIL path.
	DefaultServerGoroutineLimit = 256

	DefaultTransportMax          = 64
	DefaultQUICConfigCacheSize   = 128 // max cached QUIC configs (LRU)
	DefaultTLSSessionCacheSize   = 128
	DefaultDTLSSessionCacheSize  = 128
	DefaultTLCPSessionCacheSize  = 128
	DefaultDTLCPSessionCacheSize = 128
	DefaultHTTPTLCPClientMax     = 64 // max cached TLCP DoH HTTP clients
	DefaultMaxIdleConns          = 100
	DefaultMaxIdleConnsPerHost   = 8
	DefaultDOTWriteChannelSize   = 64
	DefaultDOHMaxRequestSize     = 65535 // max DoH request body size (RFC 8484 §6)

	DefaultTokenStoreCapacity     = 32  // QUIC LRU token store capacity per key
	DefaultTokenStoreMaxEntries   = 128 // QUIC LRU token store max total entries
	DefaultQUICAddrCacheSize      = 128 // RFC 9000: address validation token cache (LRU entries)
	DefaultSecureTransportRetries = 2   // DoH/DoH3 recreate-and-retry attempts
)

// =============================================================================
// Protocol Identifiers — protocol name strings, content types, and DNSSEC status.
// =============================================================================

const (
	DNSSECStatusSecure   = "secure"
	DNSSECStatusInsecure = "insecure"
	DNSSECStatusBogus    = "bogus"

	ProtoPing = "ping"
	ProtoHTTP = "http"

	ProtoUDP = "udp"
	ProtoTCP = "tcp"

	ProtoDNS    = "dns"
	ProtoDNSTCP = "dns-tcp"

	ProtoRecursive = "recursive" // built-in recursive resolver

	ProtoTLS   = "tls"
	ProtoQUIC  = "quic"
	ProtoHTTPS = "https"
	ProtoHTTP3 = "http3"

	ProtoDNSCrypt    = "dnscrypt"     // DNSCrypt v2 encrypted DNS (UDP)
	ProtoDNSCryptTCP = "dnscrypt-tcp" // DNSCrypt v2 encrypted DNS (TCP)

	ProtoTLCP     = "tlcp"      // DoT over TLCP (GB/T 38636-2020)
	ProtoHTTPTLCP = "http-tlcp" // DoH over TLCP
	ProtoDTLS     = "dtls"      // DNS-over-DTLS (RFC 8094)
	ProtoDTLCP    = "dtlcp"     // DNS-over-DTLCP (GM/T 0128-2023)

	ProtoODoH = "odoh" // Oblivious DoH (RFC 9230)

	RiderODoH       = "odoh"       // rider name: the ODoH family mounts
	RiderAnonymized = "anonymized" // rider name: the Anonymized DNSCrypt relay role
	RiderJSON       = "json"       // rider name: the DNS-over-HTTPS JSON API mounts (Google /resolve schema)
	ProtoODoHTLCP   = "odoh-tlcp"  // ODoH over TLCP: the client hops ride the GB/T 38636 record layer
	ProtoODoH3      = "odoh3"      // ODoH over HTTP/3: the client hops ride QUIC (named after http3)

	// JSON API vocabulary: `json` names the rider on an HTTP-family listener
	// AND its standalone TLS listener (the odoh precedent — one word, both
	// forms); json3 / json-tlcp name only the DoH3 / HTTP-over-TLCP rider
	// mounts, which have no standalone form.  All three are the journal
	// labels the service puts on edns.RequestMeta.Protocol — each its own
	// stats bucket beside the wire protocol's.  Only `json` has a
	// descriptor entry; the JSON API is a format the HTTP family carries,
	// never an upstream transport of its own.
	ProtoJSON     = "json"      // the json rider on the https listener, or the standalone json listener
	ProtoJSON3    = "json3"     // the json rider on the http3 listener
	ProtoJSONTLCP = "json-tlcp" // the json rider on the http-tlcp listener

	// Relay-role journal labels — opaque relay traffic has its own protocol
	// bucket per record layer and role, beside the target role's odoh /
	// odoh3 / odoh-tlcp buckets (the odoh relay role) and the dnscrypt
	// listener's target buckets (the anonymized DNSCrypt relay, UDP and
	// TCP).  Labels only, no descriptor entries.
	ProtoODoHRelay        = "odoh-relay"
	ProtoODoH3Relay       = "odoh3-relay"
	ProtoODoHTLCPRelay    = "odoh-tlcp-relay"
	ProtoDNSCryptRelay    = "dnscrypt-relay"
	ProtoDNSCryptTCPRelay = "dnscrypt-tcp-relay"

	ProtoSOCKS5 = "socks5" // SOCKS5 proxy URL scheme (RFC 1928)
)

// =============================================================================
// Oblivious DoH (RFC 9230) — listener paths, modes, and media types.
// =============================================================================

const (
	// DefaultODoHTargetPath is the ODoH target query path (RFC 9230 §4.2).
	DefaultODoHTargetPath = "/dns-query"
	// DefaultODoHRelayPath is the ODoH relay endpoint, matching the
	// folbricht/routedns reference (ODOH_PROXY_PATH) that most self-hosted
	// relays follow.  Relay stamps advertise the path their operator chose
	// (the public odohrelay-crypto-sx serves "/", odohrelay-numa
	// "/relay") — set the odoh site's paths.relay to match whichever stamp
	// you publish.
	DefaultODoHRelayPath = "/proxy"
	// DefaultODoHConfigsPath is the key-config discovery path: RFC 9230 §5
	// leaves discovery out of scope, this is the de-facto odoh-go/routedns
	// convention.
	DefaultODoHConfigsPath = "/.well-known/odohconfigs"
	// MimeTypeODoH is the RFC 9230 §12.1 media type.
	MimeTypeODoH = "application/oblivious-dns-message"
	// MimeTypeODoHConfigs is the de-facto odoh-go/routedns media type of the
	// ObliviousDoHConfigs blob served at the configs path — RFC 9230 §5
	// puts discovery out of scope and registers no media type for it.
	MimeTypeODoHConfigs = "application/octet-stream"
	// ODoHConfigsCacheControl tells clients how long they may cache the
	// key-config blob (RFC 9230 §5: the format carries no TTL, so the
	// HTTP header is the only freshness signal).
	ODoHConfigsCacheControl = "max-age=3600"
	// DefaultODoHKeyRotation is the key_rotation_period default: RFC 9230
	// §5 RECOMMENDS that servers rotate keys every day.  The explicit
	// ODoHRotationOff sentinel (or "0") disables rotation.
	DefaultODoHKeyRotation = 24 * time.Hour
	// ODoHRotationOff is the key_rotation_period sentinel that disables the
	// default daily rotation ("0" means the same).
	ODoHRotationOff = "off"
	// DefaultODoHKeyRotationMin is the floor for both key_rotation knobs: a
	// faster rotation would churn configs faster than clients can fetch.
	DefaultODoHKeyRotationMin = time.Minute
	// DefaultODoHKeyRotationOverlap keeps a retired key decryptable for a
	// full configs-cache lifetime: clients holding the old blob seal to the
	// old key until their Cache-Control expires, and that query must answer
	// instead of 401-refetching.
	DefaultODoHKeyRotationOverlap = 24 * time.Hour
	// ODoH site modes (the odoh rider or the standalone entry).
	ODoHModeTarget = "target"
	ODoHModeRelay  = "relay"
	ODoHModeDual   = "dual"
)

// =============================================================================
// DNS-over-HTTPS JSON API (the `json` rider) — default path and media type.
// =============================================================================

const (
	// DefaultJSONPath is the JSON API's default path on a listener: the
	// HTTP family's own query path (DefaultQueryPath, /dns-query) — the
	// JSON form rides the DoH path, selected by Accept: application/dns-json.
	// The standalone `json` listener defaults its path to it; a `json` rider
	// needs no path at all (the ridden listener's path serves), and an extra
	// path (e.g. /resolve for Google-style clients) is opt-in through
	// JSONPolicy.Path.
	DefaultJSONPath = DefaultQueryPath
	// MimeTypeDNSJSON is the JSON API's response media type — Cloudflare's
	// Accept value.  The format has no RFC and no IANA registration; the
	// name is the one both public resolvers document.  It is also the API's
	// only dispatcher: the JSON representation is served on the HTTP-family
	// listener's own path and on the rider's optional extra path when the
	// request declares Accept: application/dns-json.
	MimeTypeDNSJSON = "application/dns-json"
)

// DefaultODoHConfigTTL bounds how long the upstream client caches a target's
// ObliviousDoHConfigs before re-fetching when the target sends no parseable
// Cache-Control (matches routedns's 24h cache).
const DefaultODoHConfigTTL = 24 * time.Hour

// DefaultODoHConfigTTLMin / DefaultODoHConfigTTLMax clamp a target's
// advertised Cache-Control max-age so a broken or hostile header can neither
// pin stale configs forever nor thrash the discovery endpoint.
const (
	DefaultODoHConfigTTLMin = time.Minute
	DefaultODoHConfigTTLMax = 7 * 24 * time.Hour
)

// =============================================================================
// DNSCrypt — DNSCrypt v2 protocol defaults.
// =============================================================================

const (
	DefaultDNSCryptCertificateTTL     = 24 * time.Hour // cert validity period (matches ref encrypted-dns-server)
	DefaultDNSCryptCertificateRenewal = 8 * time.Hour  // renewal interval — a new window is minted every 8h (matches ref)
	// DefaultDNSCryptMintCatchup caps the catch-up walk in deriveAndSign:
	// windows older than this many renewals past now are skipped without
	// signing (their certificates are long expired — no client can hold a
	// live one) while the seed ratchet still advances through every step.
	// A short renewal period plus a long downtime would otherwise mint an
	// unbounded window list at startup.
	DefaultDNSCryptMintCatchup        = 4
	DefaultDNSCryptSharedKeyCacheSize = 2048 // max cached shared keys per server
	DefaultDNSCryptReplayCacheSize    = 8192 // max tracked (client, nonce) replay entries
	DefaultDNSCryptReplayAllow        = 3    // occurrences per window before dropping (UDP retransmits are legitimate)
	DefaultDNSCryptReplayWindow       = 10 * time.Second
	// DefaultDNSCryptEphemeralKeyWindow bounds how long the CLIENT-side
	// ephemeral X25519 key pair (ephemeralKeys upstreams) lives before
	// rotation.  Per-query keys cost two X25519 operations per query AND
	// serialized every query to an upstream behind state.mu; a rotated
	// window keeps fresh client keys (a new ClientPk every window also
	// makes the resolver-side shared-key cache effective) while removing
	// the per-query keygen.  Tradeoff documented at prepareQuery.
	DefaultDNSCryptEphemeralKeyWindow  = time.Minute
	DefaultDNSCryptCertificateCacheTTL = 1 * time.Hour
	DefaultDNSCryptReadTimeout         = 2 * time.Second
	DefaultDNSCryptWriteTimeout        = 10 * time.Second // DNSCrypt TCP response write
	DefaultDNSCryptResponseBuffer      = 512              // cert queries use no EDNS0; TC retry goes over TCP
	DefaultDNSCryptPQTicketLifetime    = 600 * time.Second
	DefaultDNSCryptKeyPurgeInterval    = 30 * time.Second // server: safety-net sweep of expired key windows
	DefaultDNSCryptMinQueryLen         = 512              // min wire query size (matches dnscrypt-proxy InitialMinQuestionSize)
	// DefaultDNSCryptNetChangeCheckInterval bounds how often the CLIENT
	// re-snapshots the host's interface address set to detect a network move
	// (draft-denis-dprive-dnscrypt §11.7.3 — a resumption ticket is bound to
	// the network it was obtained on and must be discarded after a move).
	// Never checked per query.
	DefaultDNSCryptNetChangeCheckInterval = time.Minute

	// Anonymized DNSCrypt relay target (certificate.dnscrypt.anonymized_dns).
	DefaultDNSCryptRelayCertCacheSize = 1000 // relayed certificate cache entries (matches ref RELAYED_CERT_CACHE_SIZE)
	DefaultDNSCryptRelayCertCacheTTL  = 600 * time.Second
	DefaultDNSCryptRelayTimeout       = 2 * time.Second
	// DefaultDNSCryptRelayCertProbePaddedLen is the wire length every
	// certificate query is padded to (draft-denis-dprive-dnscrypt §11.3:
	// a client retrieving PQ certificates over UDP MUST pad the query to
	// the rollover certificate set, ~3.0 KB — an unpadded query silently
	// drops to the classical certificate for the duration of every
	// rollover window).  Relayed queries subtract the anonymized prefix
	// from the target; direct queries pad the datagram to the full value.
	// Matches dnscrypt-proxy's certProbePaddedLen.
	DefaultDNSCryptRelayCertProbePaddedLen = 3200
	// DefaultDNSCryptRelayMaxPacketSize is the relay encapsulated-query and
	// response datagram budget (matches ref DNS_MAX_PACKET_SIZE 0x1600).
	DefaultDNSCryptRelayMaxPacketSize = 5632
	// DefaultDNSCryptRelaySelfAddrRefresh bounds how often the relay's
	// isSelf gate re-scans the host's interface addresses — a per-packet
	// InterfaceAddrs() syscall would run at the attacker-chosen rate of
	// own-port relay queries.
	DefaultDNSCryptRelaySelfAddrRefresh = 30 * time.Second
	// DefaultDNSCryptRelaySocketPoolIdle is how many wildcard UDP sockets
	// the anonymized relay recycles across exchanges: per-query socket
	// create/close is pure fd churn under relay load, and the cap bounds
	// the idle-fd footprint (in-flight sockets are bounded by the worker
	// pool above this).
	DefaultDNSCryptRelaySocketPoolIdle = 64
)

// =============================================================================
// Proxy & SOCKS5 — proxy defaults and SOCKS5 protocol constants (RFC 1928).
// =============================================================================

const (
	DefaultProxyPort = "1080"

	SOCKS5UDPHeaderLenIPv4 = 10 // IPv4 SOCKS5 UDP header length
	SOCKS5UDPHeaderLenIPv6 = 22 // IPv6 SOCKS5 UDP header length
)

// =============================================================================
// ALPN — protocol identifiers for secure DNS transport negotiation.
// =============================================================================

var (
	NextProtoDOT = []string{"dot"}            // RFC 7858: DNS-over-TLS
	NextProtoDOH = []string{"h2", "http/1.1"} // RFC 8484: DNS-over-HTTPS (h2 preferred, HTTP/1.1 fallback — matching the shared-port listener)
	// NextProtoHTTPTLCP is the ALPN of DoH over TLCP: the TLCP HTTP stack
	// serves HTTP/1.1 only (net/http does not see a tlcp.Conn as TLS, and
	// HTTP/2 over TLCP is not implemented), so it must not offer h2.
	NextProtoHTTPTLCP = []string{"http/1.1"}
	NextProtoDOQ      = []string{"doq"} // RFC 9250: DNS-over-QUIC
	NextProtoDOH3     = []string{"h3"}  // DNS-over-HTTP/3
)

// =============================================================================
// Application — build-time identity defaults (overridden via ldflags).
// =============================================================================

var (
	// DefaultProjectName is the default application name, used in CHAOS records
	// and zone rule names before the build-time value takes effect.
	DefaultProjectName = "ZJDNS"

	// DefaultVersion is the default build version, used in CHAOS records before the
	// build-time value (set via ldflags) takes effect.
	DefaultVersion = "dev"
)

// DefaultRelayAllowPorts is the fail-closed default target-port policy of
// EVERY relay role — the ODoH relay and the Anonymized DNSCrypt relay
// alike: an empty ports.allow list means 443 only.  One vocabulary, one
// default: a relay without explicit ports forwards HTTPS/DNSCrypt-443
// targets and is not a public port prober.
var DefaultRelayAllowPorts = []int{443}

// DefaultODoHRelayAllowPorts is the ODoH-facing name of the shared default
// (RFC 9230 targets are HTTPS endpoints; the anonymized DNSCrypt relay
// applies the same list).
var DefaultODoHRelayAllowPorts = DefaultRelayAllowPorts

// DefaultUDPDispatchShards is the shared-port UDP dispatch fan-out:
// SO_REUSEPORT lets each shard bind the same port and the kernel hashes
// every flow (4-tuple) to exactly one shard, so per-client packet
// affinity holds while the single-goroutine ReadFromUDP loop — the
// shared-port throughput ceiling — parallelises.  Each shard duplicates
// the per-protocol demux state; the per-client admission semaphore is
// shared, keeping the global flood bound.  Platforms without
// SO_REUSEPORT (Windows) collapse to one shard.  Scaled by core count
// (capped at 32): a fixed small count caps the receive parallelism on
// large hosts, a fixed large one wastes sockets on small hosts.
var DefaultUDPDispatchShards = min(runtime.NumCPU(), 32)

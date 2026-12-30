package config

// FeatureFlags enables optional features: KTLS, DDR, ECS,
// cache, latency probes, and stats.
type FeatureFlags struct {
	KTLS *KTLSSettings `json:"ktls,omitzero"`
	// AddressFamily restricts recursive fan-out to one address family:
	// "dual" (default, empty) keeps both, "ipv4" drops IPv6 addresses,
	// "ipv6" drops IPv4 addresses.  Explicit operator choice — no runtime
	// reachability probing.
	AddressFamily string        `json:"address_family,omitzero"`
	DDR           DDRSettings   `json:"ddr,omitzero"`
	ECS           ECSConfig     `json:"ecs,omitzero"`
	Cache         CacheSettings `json:"cache,omitzero"`
	// StateFile is the unified multi-namespace persistence file for the
	// cache entries, latency samples, delegation snapshots and DNSCrypt
	// state (one spillfile-backed store, one record namespace per module).
	// Empty (default) disables all disk persistence — every store runs
	// memory-only.
	StateFile    string             `json:"state_file,omitzero"`
	LatencyProbe []LatencyProbeStep `json:"latency_probe,omitzero"`
	DNS64        *DNS64Config       `json:"dns64,omitzero"`
}

// KTLSSettings configures kernel TLS offload for DoT/DoH server listeners.
type KTLSSettings struct {
	KernelTX bool `json:"kernel_tx,omitzero"`
	KernelRX bool `json:"kernel_rx,omitzero"`
}

// DNS64Config holds settings for DNS64 (RFC 6147) AAAA synthesis.
type DNS64Config struct {
	Prefix string `json:"prefix,omitzero"` // e.g. "64:ff9b::/96", defaults to RFC 6052 well-known
}

// DDRSettings configures Discovery of Designated Resolvers (DDR) advertisement.
// The server domain is in certificate.domain.  DDR also publishes RFC 9606
// RESINFO records for resolver.arpa (+ the DDR domain).
type DDRSettings struct {
	IPv4 string `json:"ipv4,omitzero"`
	IPv6 string `json:"ipv6,omitzero"`
	// InfoURL is the optional RFC 9606 infourl key: an https diagnostic page
	// URL advertised in the RESINFO record.
	InfoURL string `json:"infourl,omitzero"`
}

// CacheSettings configures the cache subsystem's three stores (entries,
// latency, delegation), each with its own limit and persistence, plus the
// RFC 8198 aggressive negative cache.
type CacheSettings struct {
	Entries    CacheStoreSettings `json:"entries,omitzero"`
	Latency    CacheStoreSettings `json:"latency,omitzero"`
	Delegation CacheStoreSettings `json:"delegation,omitzero"`
	// AggressiveNSEC enables RFC 8198 synthesis of NXDOMAIN/NODATA from
	// cached, signature-verified NSEC/NSEC3 ranges (default true).  Only
	// cryptographically validated denials participate — forwarding upstreams
	// whose answers are merely AD-flagged never feed the index.
	AggressiveNSEC *bool `json:"aggressive_nsec,omitzero"`
}

// CacheStoreSettings bounds one cache store: a two-tier limit (in-memory +
// disk spill; the disk tier follows features.state_file).  PreferStale is
// entries-only — it is ignored by latency/delegation.
type CacheStoreSettings struct {
	Limit       LimitSettings `json:"limit,omitzero"`
	PreferStale bool          `json:"prefer_stale,omitzero"`
}

// LimitSettings defines the two-tier capacity in entries.  Mem bounds the
// in-memory LRU (0 applies the store default); Disk bounds the spill file
// records (0 = unbounded).  Negative values are rejected at load
// (validateCache).  The disk tier is only active when StateFile is
// non-empty.
type LimitSettings struct {
	Mem  int `json:"mem,omitzero"`
	Disk int `json:"disk,omitzero"`
}

// LatencyProbeStep defines a single latency probe step with protocol, port,
// and timeout.
type LatencyProbeStep struct {
	Protocol string `json:"proto"`
	Port     int    `json:"port,omitzero"`
	Timeout  int    `json:"timeout,omitzero"`
}

// AggressiveNSECEnabled resolves the RFC 8198 toggle (default true).
func (c *CacheSettings) AggressiveNSECEnabled() bool {
	return c.AggressiveNSEC == nil || *c.AggressiveNSEC
}

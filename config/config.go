// Package config provides configuration types.
package config

import (
	"fmt"
	"net"

	zdnsutil "zjdns/internal/dnsutil"
)

// ServerConfig is the top-level configuration structure for the DNS server.
type ServerConfig struct {
	Server   ServerSettings   `json:"server"`
	Upstream []UpstreamServer `json:"upstream,omitzero"`
	Zone     []ZoneRule       `json:"zone,omitzero"`
	RuleSet  []RuleSet        `json:"ruleset,omitzero"`
}

// ServerSettings contains the server runtime settings and feature flags.
type ServerSettings struct {
	Pprof       string              `json:"pprof,omitzero"`
	LogLevel    string              `json:"log_level,omitzero"`
	Protocol    ProtocolSettings    `json:"protocol,omitzero"`
	Certificate CertificateSettings `json:"certificate,omitzero"`
	Features    FeatureFlags        `json:"features,omitzero"`
	// TrustedProxies lists reverse-proxy addresses (CIDR blocks or bare
	// IPs) for the HTTP-based listeners (DoH, DoH3, HTTPTLCP).  When the
	// direct peer falls inside one of these networks, the client IP is
	// taken from the CF-Connecting-IP, True-Client-IP, X-Real-IP, or
	// X-Forwarded-For header (in that order) instead of the socket
	// address.  Empty (default) keeps the socket address — headers are
	// never trusted.
	TrustedProxies []string `json:"trusted_proxies,omitzero"`
	// ACL is the IP-based access control list for the query pipeline; see
	// ACLSettings for the deny/allowlist semantics.  Empty (default)
	// allows everything.
	ACL ACLSettings `json:"acl,omitzero"`
}

// ProtocolSettings holds the port and endpoint configuration for every DNS
// transport protocol that the server can listen on.  A protocol is enabled when
// its field is non-empty; an empty/omitted field means the listener is skipped.
type ProtocolSettings struct {
	UDP      string        `json:"udp,omitzero"`
	TCP      string        `json:"tcp,omitzero"`
	TLS      string        `json:"tls,omitzero"`
	QUIC     string        `json:"quic,omitzero"`
	HTTPS    HTTPSEndpoint `json:"https,omitzero"`
	HTTP3    HTTPSEndpoint `json:"http3,omitzero"`
	TLCP     string        `json:"tlcp,omitzero"`
	HTTPTLCP HTTPSEndpoint `json:"http_tlcp,omitzero"`
	DTLS     string        `json:"dtls,omitzero"`
	DTLCP    string        `json:"dtlcp,omitzero"`
	DNSCrypt string        `json:"dnscrypt,omitzero"`
	// ODoH serves Oblivious DoH (RFC 9230) over TLS: it rides the DoH
	// listener when port equals protocol.https.port, otherwise binds a
	// dedicated standalone TLS listener.
	ODOH ODoHSettings `json:"odoh,omitzero"`
	// ODOH3 serves oDoH over QUIC: it rides the DoH3 listener, so port must
	// equal protocol.http3.port (validated).
	ODOH3 ODoHSettings `json:"odoh3,omitzero"`
	// ODOHTLCP serves oDoH over HTTP-over-TLCP: it rides the DoH-TLCP
	// listener, so port must equal protocol.http_tlcp.port (validated).
	ODOHTLCP ODoHSettings `json:"odoh_tlcp,omitzero"`
}

// HTTPSEndpoint holds the port and HTTP endpoint path for HTTP-based DNS
// transports (DoH, DoH3, TLCP DoH).
type HTTPSEndpoint struct {
	Port     string `json:"port,omitzero"`
	Endpoint string `json:"endpoint,omitzero"`
}

// ODoHSettings holds one oDoH transport family's listener settings: port,
// the target/relay/configs paths, serving mode, and the relay forwarding
// policy.  The port is the enable switch (non-empty = family served); the
// HPKE key identity is shared by all three families and lives in
// certificate.odoh.
type ODoHSettings struct {
	// Port is the family's enable switch.  odoh: rides the DoH listener
	// when it equals protocol.https.port, otherwise binds a standalone
	// TLS listener.  odoh3 / odoh_tlcp carry no listener of their own —
	// the port must equal protocol.http3.port / protocol.http_tlcp.port.
	Port string `json:"port,omitzero"`
	// TargetPath is the oDoH target query path (default /dns-query) — the
	// "targetpath" the relay template carries (RFC 9230 §4.1).
	TargetPath string `json:"target_path,omitzero"`
	// RelayPath is the relay endpoint path (default /proxy, matching the
	// folbricht/routedns reference).  Relay stamps advertise the path
	// their operator chose, so override it to match whichever stamp you
	// publish.  It must not shadow the target, configs, or the family's
	// shared-port DoH path — the relay is matched by path before the
	// media-type dispatch.
	RelayPath string `json:"relay_path,omitzero"`
	// ConfigsPath is the key-config discovery path (default
	// /.well-known/odohconfigs): RFC 9230 §5 leaves discovery out of
	// scope, the default is the de-facto odoh-go/routedns convention —
	// override only when your clients fetch elsewhere.  Like relay_path,
	// it must not shadow the family's shared-port DoH path.
	ConfigsPath string `json:"configs_path,omitzero"`
	// Mode is one of "target" (default), "relay", or "dual".  A relay
	// forwards oblivious queries to targethost/targetpath without reading
	// them; dual serves both roles plus the key-config endpoint.
	Mode string `json:"mode,omitzero"`
	// RelayAllowPrivate lets the relay (relay/dual modes) forward to
	// private, loopback, link-local, and shared-address targets.  Off by
	// default: a relay is reachable by any client, and forwarding to
	// internal addresses would make it a door into the operator's network.
	RelayAllowPrivate bool `json:"relay_allow_private,omitzero"`
	// RelaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop, for targets serving private or self-signed
	// certificates.  Client privacy is unaffected either way — the relay
	// only ever carries HPKE ciphertext.
	RelaySkipTLSVerify bool `json:"relay_skip_tls_verify,omitzero"`
	// RelayAllowPorts restricts the target ports a relay may forward to.
	// Empty means the default (443 only): oDoH targets are HTTPS endpoints,
	// and an unrestricted relay doubles as a public-internet TLS port
	// prober.  Explicit entries replace the default (fail-closed, mirroring
	// the DNSCrypt anonymized relay's allowed_ports).
	RelayAllowPorts []int `json:"relay_allow_ports,omitzero"`
}

// CertificateSettings holds the unified TLS, TLCP, and DNSCrypt certificate and key
// material for server listeners.  Domain is the server identity (e.g. SNI
// hostname), used for self-signed cert generation and DNSCrypt provider name
// derivation.
type CertificateSettings struct {
	Domain   string              `json:"domain"`
	TLS      TLSCertificate      `json:"tls,omitzero"`
	TLCP     TLCPCertificate     `json:"tlcp,omitzero"`
	DNSCrypt DNSCryptCertificate `json:"dnscrypt,omitzero"`
	// ODoH holds the oDoH (RFC 9230) HPKE key identity.  All three oDoH
	// transport families (protocol.odoh / odoh3 / odoh_tlcp) publish and
	// decrypt with this one key — one logical target, one
	// ObliviousDoHConfigs blob on every transport.
	ODOH ODoHIdentity `json:"odoh,omitzero"`
}

// ODoHIdentity holds the HPKE key material shared by every oDoH transport
// family (the same pattern as certificate.dnscrypt holding the DNSCrypt
// identity keys).
type ODoHIdentity struct {
	// KeySeed is the optional hex HPKE key seed.  Fixed seed = stable
	// ObliviousDoHConfigs across restarts; empty generates a fresh key at
	// boot (clients re-fetch configs automatically).
	KeySeed string `json:"key_seed,omitzero"`
	// KeyRotationPeriod rotates the target key: a fresh random keypair
	// every period, published immediately at /.well-known/odohconfigs
	// (clients adopt it on their next fetch).  Default 24h — RFC 9230 §5
	// RECOMMENDS rotating keys every day; the explicit "off" (or "0")
	// sentinel keeps one key per process.  Go duration string, minimum 1m.
	KeyRotationPeriod string `json:"key_rotation_period,omitzero"`
	// KeyRotationOverlap keeps each retired key DECRYPTABLE for this long
	// after rotation: clients may cache configs for up to the configs
	// Cache-Control lifetime and still seal queries to the old key, which
	// then answers 401 and refetches.  Default 24h when rotation is on;
	// Go duration string, minimum 1m.
	KeyRotationOverlap string `json:"key_rotation_overlap,omitzero"`
}

// TLSCertificate holds the X.509 certificate configuration for TLS-based listeners
// (DoT, DoQ, DoH, DoH3).
type TLSCertificate struct {
	CertFile   string `json:"cert_file,omitzero"`
	KeyFile    string `json:"key_file,omitzero"`
	SelfSigned bool   `json:"self_signed,omitzero"`
}

// TLCPCertificate holds the SM2 certificate configuration for TLCP listeners
// (TLCP DoT and TLCP DoH).  TLCP requires two certificate pairs: one for
// signing and one for key exchange.
type TLCPCertificate struct {
	SignCertFile string `json:"sign_cert_file,omitzero"`
	SignKeyFile  string `json:"sign_key_file,omitzero"`
	EncCertFile  string `json:"enc_cert_file,omitzero"`
	EncKeyFile   string `json:"enc_key_file,omitzero"`
	SelfSigned   bool   `json:"self_signed,omitzero"`
}

// DNSCryptCertificate holds the DNSCrypt v2 identity keys.  The provider name is
// auto-derived from certificate.domain as "2.dnscrypt-cert.<domain>".
type DNSCryptCertificate struct {
	PrivateKey string `json:"private_key,omitzero"` // Ed25519 private key (hex, optional — auto-generated if empty)
	PublicKey  string `json:"public_key,omitzero"`  // Ed25519 public key (hex, optional — auto-generated if empty)
	// KeyRotationPeriod mints a fresh short-term key window every period
	// (Go duration string; default 8h, the reference interval).  The old
	// windows stay decryptable until their certificates expire — the
	// overlap is the certificate validity itself, no separate knob.
	KeyRotationPeriod string `json:"key_rotation_period,omitzero"`
	// Anonymized configures the Anonymized DNSCrypt relay target.
	// Presence of the block enables the relay (the project-wide pattern:
	// configured means on).
	Anonymized *Anonymized `json:"anonymized,omitzero"`
}

// Anonymized configures the Anonymized DNSCrypt relay target: clients
// prepend [0xff×8 0x00 0x00][16B IP][2B port] to an encrypted DNSCrypt query
// and ZJDNS forwards the encapsulated query to the target, returning only
// responses no larger than the encapsulated query (anti-amplification).
// The relayed payload is opaque to ZJDNS — it never decrypts it.  The
// pointer IS the enable switch: a nil field runs no relay, relay-magic
// datagrams fall through to the regular DNSCrypt handshake path and are
// dropped there.
type Anonymized struct {
	// AllowNonReservedPorts permits any target port >= 1024.  When false,
	// only AllowedPorts entries are acceptable targets.
	AllowNonReservedPorts bool `json:"allow_non_reserved_ports,omitzero"`
	// AllowedPorts is the explicit target-port allowlist (used alone when
	// AllowNonReservedPorts is false, in addition to it otherwise).
	AllowedPorts []uint16 `json:"allowed_ports,omitzero"`
	// BlacklistedIPs are never accepted as relay targets (CIDR prefix or
	// bare IP).
	BlacklistedIPs []string `json:"blacklisted_ips,omitzero"`
	// AllowPrivateTargets lifts the public-address requirement for relay
	// targets — loopback, RFC 1918 and link-local addresses become reachable
	// through the relay.  For tests and lab topologies; a production relay
	// must not forward into private networks (SSRF-style reachability).
	AllowPrivateTargets bool `json:"allow_private_targets,omitzero"`
}

// FeatureFlags enables optional features: KTLS, DDR, ECS,
// cache, latency probes, and stats.
type FeatureFlags struct {
	KTLS          *KTLSSettings `json:"ktls,omitzero"`
	DNSSECEnforce bool          `json:"dnssec_enforce,omitzero"`
	// AddressFamily restricts recursive fan-out to one address family:
	// "dual" (default, empty) keeps both, "ipv4" drops IPv6 addresses,
	// "ipv6" drops IPv4 addresses.  Explicit operator choice — no runtime
	// reachability probing.
	AddressFamily string        `json:"address_family,omitzero"`
	DDR           DDRSettings   `json:"ddr,omitzero"`
	ECS           ECSConfig     `json:"ecs_subnet,omitzero"`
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
// in-memory LRU (<= 0 applies the store default); Disk bounds the spill
// file records (<= 0 = unbounded).  The disk tier is only active when
// StateFile is non-empty.
type LimitSettings struct {
	Mem  int `json:"mem,omitzero"`
	Disk int `json:"disk,omitzero"`
}

// UpstreamServer defines a single upstream DNS server with address, protocol,
// and optional matching.
type UpstreamServer struct {
	Address        string `json:"address,omitzero"`
	Protocol       string `json:"protocol,omitzero"`
	ServerName     string `json:"server_name,omitzero"`
	SkipTLSVerify  bool   `json:"skip_tls_verify,omitzero"`
	PrivacyProfile string `json:"privacy_profile,omitzero"` // "strict" (RFC 8310 §6) or "opportunistic" (§5)
	SkipCache      bool   `json:"skip_cache,omitzero"`
	// Fallback marks the server as a fallback upstream: it races every
	// primary at t=0 but its result is only adopted when no primary has
	// answered within DefaultFallbackTimeout.  Fallback results are never
	// cached and carry the ZJDNS-private fallback EDE (edns.EDEZJDNSFallback)
	// so downstream ZJDNS instances refuse to cache them too.  At least one
	// non-fallback upstream is required when any fallback is configured.
	Fallback  bool     `json:"fallback,omitzero"`
	Match     []string `json:"match,omitzero"`
	Proxy     string   `json:"proxy,omitzero"`
	PublicKey string   `json:"public_key,omitzero"`
	// PQDNSCrypt marks the resolver as provisioned PQ-capable
	// (draft-denis-dprive-dnscrypt §11.9): true is STRICT — a certificate
	// response without a usable PQ certificate is an error, never a
	// classical fallback.  Default false: the client falls back to
	// classical when no PQ certificate is offered.
	PQDNSCrypt    *bool `json:"pqdnscrypt,omitzero"`
	EphemeralKeys *bool `json:"ephemeral_keys,omitzero"` // per-query X25519 keys for forward secrecy (default true)
	Poisonguard   bool  `json:"poisonguard,omitzero"`
	Spoofguard    bool  `json:"spoofguard,omitzero"`
	Splitguard    bool  `json:"splitguard,omitzero"`
	HopGuard      bool  `json:"hopguard,omitzero"`
	// CapsGuard randomizes the case bit of every ASCII letter in the outbound
	// question (DNS 0x20, draft-vixie-dnsext-dns0x20-00 §5.1) and discards
	// responses that do not echo the randomized case, retrying once with the
	// original case.  Works over every protocol.
	CapsGuard bool `json:"capsguard,omitzero"`
	// MQType lists the QTYPE values (numeric, e.g. [1, 28] for A and AAAA)
	// to bundle into queries via the RFC 10029 MQTYPE-Query EDNS option — an
	// A (1) query also asks for AAAA (28).  The primary QTYPE is excluded
	// automatically; empty (default) disables the option.
	MQType []uint16 `json:"mqtype,omitzero"`
	// Relay is the optional Oblivious DoH relay URI template (RFC 9230 §4.1)
	// for protocol "odoh" upstreams, e.g.
	// "https://relay.example/dns-query{?targethost,targetpath}".  It must
	// contain exactly the targethost and targetpath variables; empty sends
	// queries directly to the target (address).
	Relay string `json:"relay,omitzero"`
	// AnonymizedRelay routes the DNSCrypt exchange through an Anonymized
	// DNSCrypt relay (draft-denis-dprive-dnscrypt §10): the query travels
	// prefixed with the target's IP and port, and the relay — which cannot
	// decrypt it — forwards it, so the resolver never sees this server's
	// address.  Value: "IP:port", "host:port", or an sdns:// DNSCrypt-relay
	// stamp.  Protocols dnscrypt / dnscrypt-tcp only.
	AnonymizedRelay string `json:"anonymized_relay,omitzero"`
}

// ZoneRule defines a DNS zone rule for constructing synthetic responses.
// Matches on (QNAME, QTYPE, QCLASS) and returns ANSWER + AUTHORITY +
// ADDITIONAL + RCODE.  Client filtering uses CIDR match tags.
type ZoneRule struct {
	Name       string       `json:"name,omitzero"`
	File       string       `json:"file,omitzero"`
	Match      []string     `json:"match,omitzero"`
	Rcode      int          `json:"rcode,omitzero"`
	Answer     []ZoneRecord `json:"answer,omitzero"`
	Authority  []ZoneRecord `json:"authority,omitzero"`
	Additional []ZoneRecord `json:"additional,omitzero"`

	// DynamicContent, when set, provides a function that returns TXT record
	// values at query time (e.g. for ZJDNS.stats / ZJDNS.whoami / db clear).
	// The client's source IP is passed for per-client data (whoami).
	DynamicContent func(clientIP net.IP) []string `json:"-"`
}

// ZoneRecord defines a single DNS resource record for zone responses.
// Type and Class are numeric (IANA-registered values), enabling zero-allocation
// lookup and forward compatibility with new DNS types.
type ZoneRecord struct {
	Name    string `json:"name,omitzero"`
	Type    uint16 `json:"type"`
	Class   uint16 `json:"class,omitzero"`
	TTL     uint32 `json:"ttl,omitzero"`
	Content string `json:"content"`
}

// RuleSet defines a tag-bearing rule that can match by client IP (CIDR),
// query domain (suffix), or both. Files contain one entry per line (# comments).
type RuleSet struct {
	Tag  string   `json:"tag"`
	Type string   `json:"type"`
	Rule []string `json:"rule,omitzero"`
	File string   `json:"file,omitzero"`
}

// LatencyProbeStep defines a single latency probe step with protocol, port,
// and timeout.
type LatencyProbeStep struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port,omitzero"`
	Timeout  int    `json:"timeout,omitzero"`
}

// DNSCryptV2Prefix is the provider name prefix for DNSCrypt v2 certificates.
const DNSCryptV2Prefix = "2.dnscrypt-cert."

// Empty reports whether the family block is absent (all fields zero): with
// omitzero such a block is indistinguishable from an omitted one, and the
// port is the enable switch anyway.
func (s *ODoHSettings) Empty() bool {
	return s.Port == "" && s.Mode == "" && s.TargetPath == "" && s.RelayPath == "" && s.ConfigsPath == "" &&
		!s.RelayAllowPrivate && !s.RelaySkipTLSVerify && len(s.RelayAllowPorts) == 0
}

// AggressiveNSECEnabled resolves the RFC 8198 toggle (default true).
func (c *CacheSettings) AggressiveNSECEnabled() bool {
	return c.AggressiveNSEC == nil || *c.AggressiveNSEC
}

// ParsedTrustedProxies parses ServerSettings.TrustedProxies into networks.
// Returns nil for an empty list.
func (s *ServerSettings) ParsedTrustedProxies() ([]*net.IPNet, error) {
	nets, err := zdnsutil.ParseIPNets(s.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	return nets, nil
}

// ProviderName returns the DNSCrypt v2 provider name derived from the DDR
// domain (e.g. "2.dnscrypt-cert.example.com").
func (d *DNSCryptCertificate) ProviderName(domain string) string {
	if domain == "" {
		return DNSCryptV2Prefix
	}
	return DNSCryptV2Prefix + domain
}

// IsEnabled reports whether the TLCP certificate material is configured.
func (t *TLCPCertificate) IsEnabled() bool {
	return t.SelfSigned || (t.SignCertFile != "" && t.SignKeyFile != "" && t.EncCertFile != "" && t.EncKeyFile != "")
}

// IsEnabled reports whether the TLS certificate material is configured.
func (t *TLSCertificate) IsEnabled() bool {
	return t.SelfSigned || (t.CertFile != "" && t.KeyFile != "")
}

// IsRecursive reports whether the upstream server is the built-in recursive
// resolver (Protocol = "recursive").
func (s *UpstreamServer) IsRecursive() bool {
	if s == nil {
		return false
	}
	return s.Protocol == ProtoRecursive
}

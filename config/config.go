// Package config provides configuration types.
package config

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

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
	Listeners   []ListenerConfig    `json:"listeners,omitzero"`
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

// ListenerConfig declares one inbound listener: which protocol, where to
// bind, and which riders to mount.  Two listeners may share one port when
// the protocol descriptors admit it (record-layer or first-datagram demux)
// — see ProtocolDescriptor.Shares.  Riding is explicit: an odoh entry on
// its own port is a standalone listener; an odoh rider mounted on a DoH
// listener serves the family over that listener's record layer.
type ListenerConfig struct {
	// Proto selects the protocol (config.Protocol descriptor name, e.g.
	// "udp", "doh" family names are the descriptor names: "https", "http3",
	// "http-tlcp"...).
	Proto string `json:"proto"`
	// Port to bind.  Empty applies the descriptor default (53/853/443 per
	// protocol).
	Port string `json:"port,omitzero"`
	// Path is the HTTP query path for HTTP-family listeners (DoH, DoH3,
	// HTTP-over-TLCP, standalone oDoH; default /dns-query).
	Path string `json:"path,omitzero"`
	// Riders mounts rider services onto the listener (HTTP families only —
	// see ProtocolDescriptor.AcceptsRiders).  Each mount carries its own
	// settings, so the same rider may serve differently per family.
	Riders []RiderMount `json:"riders,omitzero"`
	// Relay carries the relay role's forwarding policy — the standalone
	// odoh entry's relay half (the dnscrypt listener's anonymized rider
	// carries its own on the mount; pointer = relay serving enabled,
	// project pattern).  The relayed payload stays opaque; the policy
	// gates the target.
	Relay *RelayPolicy `json:"relay,omitzero"`

	// ODoHPolicy carries the standalone odoh listener's serving settings.
	ODoHPolicy `json:",omitzero"`
}

// RiderMount mounts one rider service on a listener.  Name selects the
// rider ("odoh" and "anonymized" today); the settings blocks are
// rider-specific and validated per name.
type RiderMount struct {
	// Name is the rider key (ProtocolDescriptor.AcceptsRiders vocabulary).
	Name string `json:"name"`

	// ODoHPolicy carries the odoh rider's serving settings (mode + the
	// three endpoint paths) for this mount.
	ODoHPolicy `json:",omitzero"`

	// Relay carries the anonymized DNSCrypt rider's target policy (and the
	// odoh relay's forwarding policy — one shared vocabulary).  Pointer =
	// relay serving enabled on this mount, project pattern.
	Relay *RelayPolicy `json:"relay,omitzero"`
}

// ODoHPolicy holds one oDoH serving site's settings — a standalone listener
// entry or a rider mount; the HPKE key identity is shared by all sites and
// lives in certificate.odoh.  Flattened into its parent JSON.
type ODoHPolicy struct {
	// Paths groups the family's three endpoint paths — one vocabulary,
	// the shape mirroring the relay{} policy block beside it.  (Plural:
	// the listener's own "path" key is the HTTP query path.)
	Paths *ODoHPaths `json:"paths,omitzero"`
	// Mode is one of "target" (default), "relay", or "dual".  A relay
	// forwards oblivious queries to targethost/targetpath without reading
	// them; dual serves both roles plus the key-config endpoint.
	Mode string `json:"mode,omitzero"`
	// Relay is the relay role's forwarding policy (relay/dual modes;
	// pointer = relay serving enabled, project pattern).  Shared with the
	// anonymized DNSCrypt rider — one RelayPolicy vocabulary.
	Relay *RelayPolicy `json:"relay,omitzero"`
}

// ODoHPaths are the oDoH family's three endpoint paths.  Defaults: target
// /dns-query, relay /proxy (the folbricht/routedns reference — relay
// stamps advertise the operator's path, so override to match), configs
// /.well-known/odohconfigs (RFC 9230 §5 leaves discovery out of scope;
// the default is the de-facto odoh-go/routedns convention).
type ODoHPaths struct {
	// TargetPath is the oDoH target query path — the "targetpath" the
	// relay template carries (RFC 9230 §4.1).  It is matched by media
	// type and may equal a shared-port DoH path.
	TargetPath string `json:"target,omitzero"`
	// RelayPath is the relay endpoint path.  It must not shadow the
	// target, configs, or the ridden listener's DoH path — the relay is
	// matched by path before the media-type dispatch.
	RelayPath string `json:"relay,omitzero"`
	// ConfigsPath is the key-config discovery path.  Like relay_path, it
	// must not shadow the family's shared-port DoH path.
	ConfigsPath string `json:"configs,omitzero"`
}

// RelayPolicy is the shared relay forwarding policy: what a relay may
// forward to.  oDoH (RFC 9230) and the Anonymized DNSCrypt relay
// (draft-denis-dprive-dnscrypt §10) consume the same vocabulary — the
// gates differ only by transport: skip_tls_verify applies to the oDoH
// relay's HTTPS hop (the DNSCrypt hop is plain UDP and ignores it), the
// remaining gates are transport-neutral.  Both the vocabulary AND the
// conflict semantics are the ACL's (config.ACLSettings): allow wins —
// an allow entry admits its targets outright, deny entries shape the
// default posture but cannot veto an explicit allow entry.  The one
// deliberate divergence from the ACL: the DEFAULT posture (no list
// matched) stays fail-closed — public global unicast only, the §10.3
// special-use table and private/loopback ranges rejected, 443 only — an
// unconfigured relay must not become a public-internet port prober.
// The experiment posture is simply a wide allow entry ("0.0.0.0/0",
// "::/0") — visible in the list instead of hidden in a boolean.
type RelayPolicy struct {
	// Ports is the target-port policy: allow wins over deny (ACL-style);
	// an empty allow list compiles the fail-closed 443 default.
	Ports *RelayPorts `json:"ports,omitzero"`
	// Addresses is the target-address policy: allow wins over deny
	// (ACL-style) — a listed prefix admits its addresses outright,
	// including private, loopback, CGN and the other §10.3 special-use
	// ranges (an explicit allow entry is an explicit risk acceptance).
	// An empty allow list means the default posture: public global
	// unicast only (private and loopback ranges stay denied until
	// listed — the former allow_private_targets opt-in, now an explicit
	// prefix).
	Addresses *RelayAddresses `json:"addresses,omitzero"`
	// SkipTLSVerify disables target certificate verification on the relay
	// hop (oDoH only).  Client privacy is unaffected either way — the
	// relay only ever carries HPKE ciphertext.
	SkipTLSVerify bool `json:"skip_tls_verify,omitzero"`
}

// RelayPorts is the relay target-port policy block.
type RelayPorts struct {
	// Allow is the explicit target-port allowlist.  Empty means the
	// default (443 only): an unrestricted relay doubles as a
	// public-internet port prober.  Explicit entries replace the default
	// (fail-closed) and win over deny entries (ACL allow-wins); the
	// widest legal entry "1-65535" opens every port deliberately.
	Allow []RelayPort `json:"allow,omitzero"`
	// Deny is the target-port denylist: it refuses ports under the
	// default posture, but an explicit allow entry overrides it.
	Deny []RelayPort `json:"deny,omitzero"`
}

// RelayPort is one target-port allow/deny entry: a single port (a JSON
// number, or its string form) or an inclusive range string ("1000-2000").
// Both bounds must be real port numbers (1-65535) and lo <= hi — "1-65535"
// is the widest legal entry.
type RelayPort struct {
	Lo uint16 `json:"-"`
	Hi uint16 `json:"-"`
}

// RelayAddresses is the relay target-address policy block.  Entries are
// CIDR prefixes or bare IPs.
type RelayAddresses struct {
	// Allow is the target-address allowlist: a listed prefix admits its
	// addresses outright (ACL allow-wins) — private, loopback, CGN and
	// the other §10.3 special-use ranges included.  A non-empty list
	// also default-denies every unlisted address.
	Allow []string `json:"allow,omitzero"`
	// Deny is the target-address denylist (the former blacklisted_ips):
	// it refuses addresses under the default posture, but an explicit
	// allow entry overrides it (ACL allow-wins).
	Deny []string `json:"deny,omitzero"`
}

// CertificateSettings holds the unified TLS, TLCP, and DNSCrypt certificate and key
// material for server listeners.  Domain is the server identity (e.g. SNI
// hostname), used for self-signed cert generation and DNSCrypt provider name
// derivation.
type CertificateSettings struct {
	Domain string `json:"domain"`
	// CookieSecret seeds the DNS Cookie signing secret as 32 hex chars
	// (16 bytes, RFC 9018 §4.4): anycast peers sharing one secret return
	// consistent server cookies.  Empty (default) draws a random secret
	// per instance with the usual rotation cadence.
	CookieSecret string              `json:"cookie_secret,omitzero"`
	TLS          TLSCertificate      `json:"tls,omitzero"`
	TLCP         TLCPCertificate     `json:"tlcp,omitzero"`
	DNSCrypt     DNSCryptCertificate `json:"dnscrypt,omitzero"`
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
}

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
	Protocol       string `json:"proto,omitzero"`
	ServerName     string `json:"server_name,omitzero"`
	SkipTLSVerify  bool   `json:"skip_tls_verify,omitzero"`
	PrivacyProfile string `json:"privacy_profile,omitzero"` // "strict" (RFC 8310 §6) or "opportunistic" (§5)
	SkipCache      bool   `json:"skip_cache,omitzero"`
	// DNSSECEnforce fails closed (drops bogus responses / returns SERVFAIL with
	// RFC 8914 EDE) when cryptographic DNSSEC validation fails on this upstream
	// (both forward and recursive upstreams validate unconditionally; this knob
	// controls only whether bogus responses are rejected or served unvalidated).
	DNSSECEnforce bool `json:"dnssec_enforce,omitzero"`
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
	// Defense lists the defense middlewares composed around this upstream's
	// transport, in application order (outermost first).  Names come from
	// the Defense* constants; unknown names are rejected at validation.
	Defense []string `json:"defense,omitzero"`
	// MQType lists the QTYPE values (numeric, e.g. [1, 28] for A and AAAA)
	// to bundle into queries via the RFC 10029 MQTYPE-Query EDNS option — an
	// A (1) query also asks for AAAA (28).  The primary QTYPE is excluded
	// automatically; empty (default) disables the option.
	MQType []uint16 `json:"mqtype,omitzero"`
	// Relay is the optional relay hop for upstreams that route through
	// one, keyed by protocol: the Oblivious DoH relay URI template
	// (RFC 9230 §4.1) for protocol "odoh" —
	// "https://relay.example/dns-query{?targethost,targetpath}", exactly
	// the targethost and targetpath variables; or the Anonymized DNSCrypt
	// relay (draft-denis-dprive-dnscrypt §10) for dnscrypt/dnscrypt-tcp —
	// "IP:port", "host:port", or an sdns:// DNSCrypt-relay stamp (the
	// query travels prefixed with the target's IP and port, and the relay
	// — which cannot decrypt it — forwards it, so the resolver never sees
	// this server's address).  One shared field: the relay is the relay,
	// whichever protocol rides it.  Empty sends queries directly to the
	// target (address).
	Relay string `json:"relay,omitzero"`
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
// Defense pipeline names for UpstreamServer.Defense — each entry is a
// transport middleware (server/transport/middleware) composed in list
// order around the upstream.s line.
const (
	DefensePoisonguard = "poisonguard"
	DefenseSpoofguard  = "spoofguard"
	DefenseSplitguard  = "splitguard"
	DefenseHopguard    = "hopguard"
	DefenseCapsguard   = "capsguard"
)

const DNSCryptV2Prefix = "2.dnscrypt-cert."

// UnmarshalJSON parses a number or a "N" / "N-M" string entry.
func (p *RelayPort) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(string(data))
	text = strings.Trim(text, `"`)
	if text == "" {
		return errors.New("relay port entry is empty")
	}
	loStr, hiStr, isRange := strings.Cut(text, "-")
	lo, err := parseRelayPortNumber(strings.TrimSpace(loStr))
	if err != nil {
		return err
	}
	hi := lo
	if isRange {
		if hi, err = parseRelayPortNumber(strings.TrimSpace(hiStr)); err != nil {
			return err
		}
		if hi < lo {
			return fmt.Errorf("relay port range %q: upper bound below lower bound", text)
		}
	}
	p.Lo, p.Hi = lo, hi
	return nil
}

// MarshalJSON renders a single port as a JSON number, a range as a
// "lo-hi" string.
func (p RelayPort) MarshalJSON() ([]byte, error) {
	if p.Lo == p.Hi {
		return []byte(strconv.Itoa(int(p.Lo))), nil
	}
	return []byte(fmt.Sprintf(`"%d-%d"`, p.Lo, p.Hi)), nil
}

// String renders the entry for logs: "443" or "1000-2000".
func (p RelayPort) String() string {
	if p.Lo == p.Hi {
		return strconv.Itoa(int(p.Lo))
	}
	return fmt.Sprintf("%d-%d", p.Lo, p.Hi)
}

// parseRelayPortNumber parses one port number (1-65535).
func parseRelayPortNumber(text string) (uint16, error) {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0, fmt.Errorf("relay port entry %q is not a port number", text)
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("relay port entry %d is not a port number (1-65535)", n)
	}
	return uint16(n), nil
}

// AggressiveNSECEnabled resolves the RFC 8198 toggle (default true).
// targetPath returns the target endpoint path (the default applied).
func (p *ODoHPolicy) targetPath() string {
	if p.Paths == nil || p.Paths.TargetPath == "" {
		return DefaultODoHTargetPath
	}
	return p.Paths.TargetPath
}

// relayPath returns the relay endpoint path (the default applied).
func (p *ODoHPolicy) relayPath() string {
	if p.Paths == nil || p.Paths.RelayPath == "" {
		return DefaultODoHRelayPath
	}
	return p.Paths.RelayPath
}

// configsPath returns the key-config discovery path (the default applied).
func (p *ODoHPolicy) configsPath() string {
	if p.Paths == nil || p.Paths.ConfigsPath == "" {
		return DefaultODoHConfigsPath
	}
	return p.Paths.ConfigsPath
}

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

// HasDefense reports whether the named defense middleware is configured on
// this upstream (Defense pipeline membership).
func (s *UpstreamServer) HasDefense(name string) bool {
	return slices.Contains(s.Defense, name)
}

// IsRecursive reports whether the upstream server is the built-in recursive
// resolver (Protocol = "recursive").
func (s *UpstreamServer) IsRecursive() bool {
	if s == nil {
		return false
	}
	return s.Protocol == ProtoRecursive
}

// Listener returns the listener entry for proto, or nil.
func (c *ServerConfig) Listener(proto string) *ListenerConfig {
	for i := range c.Server.Listeners {
		if c.Server.Listeners[i].Proto == proto {
			return &c.Server.Listeners[i]
		}
	}
	return nil
}

// Rider returns the named rider mount on the listener entry, or nil.
func (l *ListenerConfig) Rider(name string) *RiderMount {
	for i := range l.Riders {
		if l.Riders[i].Name == name {
			return &l.Riders[i]
		}
	}
	return nil
}

// ListenerPort returns the effective bind port for proto — the descriptor
// default applied when the entry omits port, "" when the listener is
// absent.  Nil-safe for call sites that check enablement by emptiness.
func (c *ServerConfig) ListenerPort(proto string) string {
	l := c.Listener(proto)
	if l == nil {
		return ""
	}
	if l.Port != "" {
		return l.Port
	}
	if d, ok := Protocol(proto); ok {
		return d.DefaultPort
	}
	return ""
}

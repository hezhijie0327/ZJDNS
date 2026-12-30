package config

import (
	"slices"
)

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
	// nil takes the protocol default — EnforcesDNSSEC.
	DNSSECEnforce *bool `json:"dnssec_enforce,omitzero"`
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
	// CertHashes pins the upstream's certificate chain: SHA-256 digests of
	// the DER certificates, exactly the `hashes` of an sdns:// stamp, filled
	// by stamp resolution.  A pinned upstream completes its handshake only
	// when at least one certificate of the validated chain matches a hash
	// (draft-denis-dns-stamps §6.2.1 MUST — on top of the RFC 5280
	// validation, never instead of it).  Not a config key: only a stamp
	// supplies it.
	CertHashes [][]byte `json:"-"`
	// PQDNSCrypt marks the resolver as provisioned PQ-capable
	// (draft-denis-dprive-dnscrypt §11.9): true is STRICT — a certificate
	// response without a usable PQ certificate is an error, never a
	// classical fallback.  Default false: the client falls back to
	// classical when no PQ certificate is offered.
	PQDNSCrypt    *bool `json:"pq_dnscrypt,omitzero"`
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
	// TLSFingerprint selects the ClientHello profile the eTLS upstream
	// client sends (DoT, DoH and ODoH; the QUIC lines ride stdlib
	// crypto/tls and have no such knob).  The default, TLSFingerprintAll,
	// offers every secure suite, curve and extension eTLS implements, RFC
	// 8998 SM suites included — whatever the upstream speaks, the handshake
	// can reach it.  That breadth is itself a fingerprint: nothing else on
	// the wire sends a ClientHello carrying SM4 and AEGIS.  An operator who
	// would rather read as a browser picks TLSFingerprintFirefox,
	// TLSFingerprintChrome, TLSFingerprintEdge or TLSFingerprintSafari —
	// the current ClientHello of that browser as tlsfinger records it:
	// cipher list, extension order and GREASE, plus the handshake behaviour
	// behind them (Chrome and Edge pick their AES or ChaCha20 variant by
	// the CPU's AES support, as the browsers do) — at the price of the
	// suites no browser offers.  TLSFingerprintGo is eTLS's default, the
	// standard library's ClientHello shared with every Go DNS client in the
	// wild.
	TLSFingerprint string `json:"tls_fingerprint,omitzero"`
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
	// ClientCert holds the optional client-certificate identity this
	// resolver presents when the upstream requests one (outbound mTLS;
	// RFC 8446 §4.3.2/§4.4.2, GB/T 38636-2020 §6.4.5.5 for the TLCP
	// dual-certificate form).  nil (default) sends no certificate.  See
	// ClientCertSettings for the per-family field split.
	ClientCert *ClientCertSettings `json:"client_cert,omitzero"`
}

// ClientCertSettings carries the client-certificate files one upstream
// presents when the upstream requests one — mTLS on the outbound side
// (RFC 8446 §4.3.2/§4.4.2).  The field names deliberately mirror the
// certificate blocks: CertFile/KeyFile are the single-identity pair of the
// standard TLS family (certificate.tls), SignCertFile/SignKeyFile and
// EncCertFile/EncKeyFile the GB/T 38636 dual certificate
// (certificate.tlcp) — the TLCP CertificateVerify signs over the
// encryption certificate (§6.4.5.9), so both pairs ride every mutual TLCP
// handshake.  Which pair applies is decided by the upstream's protocol
// family; a family mismatch is a config error, not a silent drop.
type ClientCertSettings struct {
	CertFile     string `json:"cert_file,omitzero"`
	KeyFile      string `json:"key_file,omitzero"`
	SignCertFile string `json:"sign_cert_file,omitzero"`
	SignKeyFile  string `json:"sign_key_file,omitzero"`
	EncCertFile  string `json:"enc_cert_file,omitzero"`
	EncKeyFile   string `json:"enc_key_file,omitzero"`
}

// Defense pipeline names for UpstreamServer.Defense — each entry is a
// transport middleware (server/transport/middleware) composed in list
// order around the upstream's line.
const (
	DefensePoisonguard = "poisonguard"
	DefenseSpoofguard  = "spoofguard"
	DefenseSplitguard  = "splitguard"
	DefenseHopguard    = "hopguard"
	DefenseCapsguard   = "capsguard"
)

// TLS ClientHello profiles for UpstreamServer.TLSFingerprint.
const (
	TLSFingerprintAll     = "all"
	TLSFingerprintFirefox = "firefox"
	TLSFingerprintChrome  = "chrome"
	TLSFingerprintEdge    = "edge"
	TLSFingerprintSafari  = "safari"
	TLSFingerprintGo      = "go"
)

// TLSFingerprintPolicy is the ClientHello profile in force for this
// upstream: the configured value, else the full capability set.
func (s *UpstreamServer) TLSFingerprintPolicy() string {
	if s.TLSFingerprint != "" {
		return s.TLSFingerprint
	}
	return TLSFingerprintAll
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

// EnforcesDNSSEC reports whether a cryptographically bogus answer from this
// upstream fails closed (SERVFAIL + RFC 8914 EDE) instead of being served
// unvalidated.  A recursive upstream defaults to fail-closed — RFC 4035 §5.5:
// a validator serving a recursive query MUST return RCODE 2 — so
// "dnssec_enforce": false is the explicit opt-out; a forwarding upstream
// defaults to serving unvalidated, and the key is the opt-in.
func (s *UpstreamServer) EnforcesDNSSEC() bool {
	if s.DNSSECEnforce != nil {
		return *s.DNSSECEnforce
	}
	return s.IsRecursive()
}

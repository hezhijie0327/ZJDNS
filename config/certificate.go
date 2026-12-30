package config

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
	// ODoH holds the ODoH (RFC 9230) HPKE key identity.  All three ODoH
	// transport family sites (TLS / QUIC / TLCP) publish and
	// decrypt with this one key — one logical target, one
	// ObliviousDoHConfigs blob on every transport.
	ODoH ODoHIdentity `json:"odoh,omitzero"`
}

// TLSCertificate holds the X.509 certificate configuration for TLS-based listeners
// (DoT, DoQ, DoH, DoH3).
type TLSCertificate struct {
	CertFile string `json:"cert_file,omitzero"`
	KeyFile  string `json:"key_file,omitzero"`
	// ClientCAFile arms inbound mTLS (RFC 8446 §4.4.2.4): when set, every
	// TLS-family listener (DoT, DoH, DoQ, DoH3, DTLS, the standalone JSON
	// and ODoH sites) requests a client certificate (§4.3.2) and aborts
	// the handshake with certificate_required unless one chaining to a CA
	// in this PEM bundle verifies.  The verified identity lands in
	// RequestMeta.ClientName ahead of the weaker path/SNI credentials.
	ClientCAFile string `json:"client_ca_file,omitzero"`
	SelfSigned   bool   `json:"self_signed,omitzero"`
}

// TLCPCertificate holds the SM2 certificate configuration for TLCP listeners
// (TLCP DoT and TLCP DoH).  TLCP requires two certificate pairs: one for
// signing and one for key exchange.
type TLCPCertificate struct {
	SignCertFile string `json:"sign_cert_file,omitzero"`
	SignKeyFile  string `json:"sign_key_file,omitzero"`
	EncCertFile  string `json:"enc_cert_file,omitzero"`
	EncKeyFile   string `json:"enc_key_file,omitzero"`
	// ClientCAFile arms inbound mTLS on the TLCP family (GB/T 38636-2020
	// §6.4.5.5): the server requests a client certificate, the client
	// answers with the dual certificate (§6.4.5.7), and the handshake
	// verifies the chain against this SM2 CA bundle.
	ClientCAFile string `json:"client_ca_file,omitzero"`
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

// DNSCryptV2Prefix is the provider name prefix for DNSCrypt v2 certificates.
const DNSCryptV2Prefix = "2.dnscrypt-cert."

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

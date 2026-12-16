// Package dnscert implements DNSCrypt certificate minting and complete
// resolver/upstream configuration generation: resolver key pairs, cert
// pairs (classic + X-Wing PQ), sdns:// stamps, and the ZJDNS JSON config.
package dnscert

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zstamp "zjdns/internal/stamp"

	"github.com/cloudflare/circl/sign/ed25519"
)

// ResolverConfig holds the DNSCrypt resolver configuration including keys and
// provider identity.  ResolverSk/ResolverPk are always X25519 keys; PQ keys
// are derived deterministically from the Ed25519 signing seed (PrivateKey)
// and the certificate window start via DerivePQKeysFromSigningSeed.
type ResolverConfig struct {
	ProviderName string
	PublicKey    string // Ed25519 public key (hex)
	PrivateKey   string // Ed25519 private key (hex)
	ResolverSk   string // X25519 secret key (hex)
	ResolverPk   string // X25519 public key (hex)
}

// CertificateBlock holds the DNSCrypt certificate settings for generated config.
type CertificateBlock struct {
	DNSCrypt config.DNSCryptCertificate `json:"dnscrypt"`
}

// certProfile is one minting profile: an ESVersion and the closure that
// derives its key material and signs the window's certificate.
type certProfile struct {
	name      string
	esVersion dnscryptcrypto.CryptoConstruction
	mint      func(rc *ResolverConfig, notBefore, notAfter uint32) (*dnscryptcrypto.Certificate, error)
}

// FullConfig is a complete ZJDNS configuration including both server-side
// DNSCrypt settings and client-side upstream entries.  It marshals to a
// single valid JSON config file.
type FullConfig struct {
	Server struct {
		Listeners   []config.ListenerConfig `json:"listeners"`
		Certificate CertificateBlock        `json:"certificate"`
	} `json:"server"`
	Upstream []config.UpstreamServer `json:"upstreams"`
}

// certProfiles is the minting registry — table order is irrelevant; the
// pair assembles by ESVersion.  A future profile registers here (its
// handshake/wire handling lands with the profile's own support work).
var certProfiles = []certProfile{
	{"classical-xchacha20", dnscryptcrypto.XChacha20Poly1305, (*ResolverConfig).NewCert},
	{"pq-xwing", dnscryptcrypto.XWingPQ, (*ResolverConfig).NewPQCert},
}

// GenerateResolverConfig generates a new resolver configuration.  If
// privateKey is nil, a new Ed25519 keypair is generated.  An X25519 short-term
// keypair is always generated; PQ keys derive from the signing seed and the
// certificate window start (see NewPQCert).
func GenerateResolverConfig(providerName string, privateKey ed25519.PrivateKey) (ResolverConfig, error) {
	cfg := ResolverConfig{}
	if !strings.HasPrefix(providerName, config.DNSCryptV2Prefix) {
		providerName = config.DNSCryptV2Prefix + providerName
	}
	cfg.ProviderName = providerName
	if privateKey == nil {
		var err error
		_, privateKey, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return cfg, fmt.Errorf("generating ed25519 key: %w", err)
		}
	}
	cfg.PrivateKey = dnscryptcrypto.HexEncodeKey(privateKey)
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok {
		return cfg, errors.New("invalid ed25519 public key type")
	}
	cfg.PublicKey = dnscryptcrypto.HexEncodeKey(publicKey)

	sk, pk, err := dnscryptcrypto.GenerateRandomKeyPair()
	if err != nil {
		return cfg, fmt.Errorf("generating resolver keys: %w", err)
	}
	cfg.ResolverSk = dnscryptcrypto.HexEncodeKey(sk[:])
	cfg.ResolverPk = dnscryptcrypto.HexEncodeKey(pk[:])
	return cfg, nil
}

// NewCert generates a signed classical X25519-XChacha20Poly1305 certificate.
// The serial is the certificate's ts_start (draft-denis-dprive-dnscrypt
// §5.5): deterministic per window, monotonic across windows — a client
// seeing a higher serial knows a newer certificate is available.  Timestamps
// are provided by the caller to guarantee alignment with the paired PQ cert.
func (rc *ResolverConfig) NewCert(notBefore, notAfter uint32) (cert *dnscryptcrypto.Certificate, err error) {
	cert = &dnscryptcrypto.Certificate{
		Serial:    notBefore,
		NotAfter:  notAfter,
		NotBefore: notBefore,
		ESVersion: dnscryptcrypto.XChacha20Poly1305,
	}

	resolverPk, err := dnscryptcrypto.HexDecodeKey(rc.ResolverPk)
	if err != nil {
		return nil, fmt.Errorf("decoding resolver public key: %w", err)
	}
	resolverSk, err := dnscryptcrypto.HexDecodeKey(rc.ResolverSk)
	if err != nil {
		return nil, fmt.Errorf("decoding resolver secret key: %w", err)
	}
	if len(resolverPk) != dnscryptcrypto.KeySize || len(resolverSk) != dnscryptcrypto.KeySize {
		// A wrong-length key is a configuration fault: silently regenerating
		// a random pair here would break the documented invariant that the
		// paired PQ cert derives from the same X25519 seed, and the usable
		// replacement keys would never be written back to the config.
		return nil, fmt.Errorf("resolver key length: sk=%d pk=%d, want %d",
			len(resolverSk), len(resolverPk), dnscryptcrypto.KeySize)
	}
	copy(cert.ResolverPk[:], resolverPk)
	copy(cert.ResolverSk[:], resolverSk)
	// ClientMagic for classical certs is the first 8 bytes of the
	// resolver public key (spec §5.5).  A key pair whose prefix is a
	// reserved wire value (ff×8 = the relay magic, "PQResume", seven zero
	// bytes) would misroute every query: refuse it with the cause instead
	// of signing a certificate that can never decrypt.
	copy(cert.ClientMagic[:], resolverPk[:dnscryptcrypto.ClientMagicSize])
	if err := dnscryptcrypto.ValidateClientMagic(cert.ClientMagic); err != nil {
		return nil, fmt.Errorf("resolver public key: %w", err)
	}

	privateKey, err := dnscryptcrypto.HexDecodeKey(rc.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decoding private key: %w", err)
	}
	cert.Sign(privateKey)
	return cert, nil
}

// NewPQCert generates a signed PQ X-Wing certificate.  The PQ keypair derives
// from the provider Ed25519 signing seed + the window start (ts_start =
// notBefore) — NOT from the classical X25519 secret, so a quantum break of
// X25519 cannot expose the PQ component (see
// DerivePQKeysFromSigningSeed).  ts_start is caller-provided (it is also the
// serial, §5.5 — see NewCert) to guarantee alignment with the paired
// classical cert and reproducibility across restarts.
func (rc *ResolverConfig) NewPQCert(notBefore, notAfter uint32) (cert *dnscryptcrypto.Certificate, err error) {
	privateKey, err := dnscryptcrypto.HexDecodeKey(rc.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("decoding private key: %w", err)
	}

	pk, sk := dnscryptcrypto.DerivePQKeysFromSigningSeed(ed25519.PrivateKey(privateKey).Seed(), notBefore)

	cert = &dnscryptcrypto.Certificate{
		Serial:       notBefore,
		NotAfter:     notAfter,
		NotBefore:    notBefore,
		ESVersion:    dnscryptcrypto.XWingPQ,
		PqPublicKey:  pk,
		PqPrivateKey: sk,
	}

	// ClientMagic for PQ certs: first 8 bytes of SHA-256(X-Wing public key),
	// matching the official encrypted-dns-server derivation, with QUIC/PDQ
	// collision escape.
	cert.ClientMagic = dnscryptcrypto.PQCertClientMagic(pk)

	binCert, err := cert.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal cert: %w", err)
	}
	cert.PqCertContext = dnscryptcrypto.PQCertContext(binCert)

	cert.Sign(privateKey)
	return cert, nil
}

// NewCertPair mints one certificate per registered profile (classical and
// PQ) under the resolver identity.  Timestamps are caller-provided so
// persisted windows can be recreated exactly; the default window is now →
// now+DefaultDNSCryptCertificateTTL.
func (rc *ResolverConfig) NewCertPair(notBefore, notAfter uint32) (*dnscryptcrypto.CertPair, error) {
	pair := &dnscryptcrypto.CertPair{}
	for _, p := range certProfiles {
		cert, err := p.mint(rc, notBefore, notAfter)
		if err != nil {
			return nil, fmt.Errorf("%s cert: %w", p.name, err)
		}
		switch p.esVersion {
		case dnscryptcrypto.XChacha20Poly1305:
			pair.Classical = cert
		case dnscryptcrypto.XWingPQ:
			pair.PQ = cert
		}
	}
	if pair.Classical == nil || pair.PQ == nil {
		return nil, fmt.Errorf("cert registry incomplete: classical=%t pq=%t", pair.Classical != nil, pair.PQ != nil)
	}
	return pair, nil
}

// CreateStamp generates a DNS stamp (sdns://) string for this resolver config.
func (rc *ResolverConfig) CreateStamp(addr string) (string, error) {
	serverPK, err := dnscryptcrypto.HexDecodeKey(rc.PublicKey)
	if err != nil {
		return "", fmt.Errorf("decoding public key: %w", err)
	}
	s := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDNSCrypt,
		Address:      addr,
		ProviderName: rc.ProviderName,
		PublicKey:    serverPK,
	}
	return s.String(), nil
}

// GenerateDNSCryptConfig generates a complete ZJDNS JSON configuration for
// the given provider name and address.  The output includes the server-side
// DNSCrypt cert + protocol config and a client-side upstream entry with the
// sdns:// stamp.
func GenerateDNSCryptConfig(provider, addr string) (string, error) {
	if provider == "" {
		return "", errors.New("provider name is required (-provider <name>)")
	}
	if !strings.Contains(addr, ":") {
		return "", fmt.Errorf("address must be host:port format (got %q)", addr)
	}
	// Shape check before key generation: an invalid port must fail without
	// paying for the Ed25519/X25519 keypair and the stamp encoding.
	_, port, _ := strings.CutLast(addr, ":")
	if pn, err := strconv.Atoi(port); err != nil || pn < 1 || pn > 65535 {
		return "", fmt.Errorf("dnscrypt address %q has no valid port", addr)
	}

	rc, err := GenerateResolverConfig(provider, nil)
	if err != nil {
		return "", fmt.Errorf("generating resolver config: %w", err)
	}

	stamp, err := rc.CreateStamp(addr)
	if err != nil {
		return "", fmt.Errorf("creating stamp: %w", err)
	}

	cfg := &FullConfig{}
	cfg.Server.Listeners = []config.ListenerConfig{{Proto: config.ProtoDNSCrypt, Port: port}}
	cfg.Server.Certificate.DNSCrypt = config.DNSCryptCertificate{
		PublicKey:  rc.PublicKey,
		PrivateKey: rc.PrivateKey,
	}
	cfg.Upstream = []config.UpstreamServer{
		{Address: stamp},
	}

	output, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshaling config: %w", err)
	}
	return string(output), nil
}

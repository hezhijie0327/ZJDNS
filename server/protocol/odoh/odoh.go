// Package odoh provides the Oblivious DoH (RFC 9230) server service: the
// three per-transport-family endpoints (TLS, QUIC, TLCP), the HPKE key
// identity shared by all of them, and the target/relay/key-config HTTP
// handlers.  It owns no socket: the tls server routes the TLS and QUIC
// families inside its DoH handlers, the HTTP-over-TLCP server receives the
// TLCP middleware through the wiring layer, and the standalone TLS listener
// (TLS family without a DoH listener on its port) stays in the tls package,
// which calls back into the Service.
package odoh

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	odohcrypto "zjdns/internal/odoh"
)

// Family configures one oDoH transport family (protocol.odoh / odoh3 /
// odoh_tlcp): serving mode, the three endpoint paths, and the relay
// forwarding policy.
type Family struct {
	Port       string // the family's enable switch (non-empty = served)
	Mode       string // "target" (default), "relay", or "dual"
	TargetPath string // default /dns-query
	// RelayPath is the relay endpoint path (default /proxy).
	RelayPath string
	// ConfigsPath is the key-config discovery path (default
	// /.well-known/odohconfigs).
	ConfigsPath string
	// RelayAllowPrivate lets the relay forward to private, loopback,
	// link-local, and shared-address targets (relay/dual modes).
	RelayAllowPrivate bool
	// RelaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop (relay/dual modes).
	RelaySkipTLSVerify bool
	// RelayAllowPorts is the target-port allowlist of the relay
	// (relay/dual modes); empty means DefaultODoHRelayAllowPorts.
	RelayAllowPorts []int
	// Rides tells the service that the DoH handlers route this family (the
	// wiring sets it from port equality).  False on the TLS family means
	// the tls server binds the standalone listener; the QUIC family always
	// rides, the TLCP family is always routed through the TLCP middleware.
	Rides bool
}

// FamilyStatus is the resolved listener-facing state of one family: what a
// transport server needs to route, bind, and log it.
type FamilyStatus struct {
	Enabled    bool
	Rides      bool
	Port       string
	Mode       string
	TargetPath string
}

// Config is the service configuration: one Family per transport, plus the
// HPKE key identity shared by all of them.
type Config struct {
	TLS  Family // rides the DoH listener or the standalone TLS listener
	QUIC Family // rides the DoH3 listener
	TLCP Family // rides the HTTP-over-TLCP listener
	// KeySeed is the optional hex HPKE key seed; empty generates a random
	// key per boot.
	KeySeed string
	// RotatePeriod rotates the shared target key every period (0 = off);
	// RotateOverlap keeps each retired key decryptable that long.
	RotatePeriod  time.Duration
	RotateOverlap time.Duration
}

// Service holds the oDoH state: the resolved per-family endpoints and the
// HPKE identity (key ring, published configs, rotator) shared by every
// family.  Read-only after New except the rotator (mutex-protected).
type Service struct {
	handler        edns.DNSHandler
	trustedProxies []*net.IPNet // proxy-header client-IP gate (nil = socket address only)

	tlsFamily  *family
	quicFamily *family
	tlcpFamily *family

	keys    *odohcrypto.KeyRing
	rotator *odohcrypto.Rotator
	// rotatePeriod is the rotator's tick period (0 = rotation off).
	rotatePeriod time.Duration
	configs      []byte
}

// family is one transport family's resolved endpoint: serving mode,
// normalized paths, and the relay forwarding policy.  Read-only after New.
type family struct {
	proto       string // config.ProtoODOH / ProtoODOH3 / ProtoODOHTLCP — RequestMeta tag
	name        string // "odoh" / "odoh3" / "odoh_tlcp" — log identity
	port        string
	rides       bool // routed by the DoH handlers (TLS: rides DoH; QUIC: always)
	mode        string
	targetPath  string
	relayPath   string
	configsPath string
	// relayAllowPrivate records the relay destination policy: false =
	// only public targets (the dial-time gate in dialRelay).
	relayAllowPrivate bool
	// relaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop (baked into relayClient's transport at New).
	relaySkipTLSVerify bool
	// relayPorts is the resolved target-port allowlist (fail-closed).
	relayPorts  map[int]struct{}
	relayClient *http.Client
}

// keySeedSize is the minimum oDoH HPKE seed length (X25519 scalar).
const keySeedSize = 32

// New resolves the three transport families and prepares the shared HPKE
// identity (target/dual) plus the per-family relay forwarding clients
// (relay/dual).  Failures (bad hex seed) are configuration errors — the
// config validator catches most of them earlier.
func New(handler edns.DNSHandler, trustedProxies []*net.IPNet, cfg *Config) (*Service, error) {
	s := &Service{handler: handler, trustedProxies: trustedProxies}
	for _, fam := range []struct {
		dst   **family
		cfgc  *Family
		proto string
		name  string
	}{
		{dst: &s.tlsFamily, cfgc: &cfg.TLS, proto: config.ProtoODOH, name: "odoh"},
		{dst: &s.quicFamily, cfgc: &cfg.QUIC, proto: config.ProtoODOH3, name: "odoh3"},
		{dst: &s.tlcpFamily, cfgc: &cfg.TLCP, proto: config.ProtoODOHTLCP, name: "odoh_tlcp"},
	} {
		if fam.cfgc.Port == "" {
			continue // family off
		}
		f, err := newFamily(fam.proto, fam.name, fam.cfgc)
		if err != nil {
			return nil, err
		}
		f.rides = fam.cfgc.Rides
		*fam.dst = f
	}
	if s.tlsFamily == nil && s.quicFamily == nil && s.tlcpFamily == nil {
		return s, nil
	}
	// One HPKE identity for every family: any target/dual family derives
	// the shared key pair once (a fixed seed reproduces the same keys —
	// restarts and families all converge on one logical target).
	for _, f := range []*family{s.tlsFamily, s.quicFamily, s.tlcpFamily} {
		if f == nil || (f.mode != config.ODoHModeTarget && f.mode != config.ODoHModeDual) {
			continue
		}
		seed, err := seed(cfg.KeySeed)
		if err != nil {
			return nil, err
		}
		kp, err := odohcrypto.NewKeyPairFromSeed(odohcrypto.DefaultKEMID, odohcrypto.DefaultKDFID, odohcrypto.DefaultAEADID, seed)
		if err != nil {
			return nil, fmt.Errorf("generate oDoH key pair: %w", err)
		}
		s.keys = odohcrypto.NewKeyRing(kp)
		s.configs = kp.Configs()
		if cfg.RotatePeriod > 0 {
			overlap := cfg.RotateOverlap
			if overlap == 0 {
				overlap = config.DefaultODoHKeyRotationOverlap
			}
			s.rotator = odohcrypto.NewRotator(kp, overlap)
			s.rotatePeriod = cfg.RotatePeriod
			log.Infof("TLS: oDoH key rotation every %s (overlap %s)", cfg.RotatePeriod, overlap)
		}
		log.Infof("TLS: oDoH target key ready (key_id %x)", kp.KeyID())
		break // the identity is shared — build it once
	}
	// Per-family relay policy: a relay is reachable by any client, so the
	// destination policy is strict by default (public targets only,
	// private ones by explicit opt-in — otherwise a door into the
	// operator's own network).
	for _, f := range []*family{s.tlsFamily, s.quicFamily, s.tlcpFamily} {
		if f == nil || (f.mode != config.ODoHModeRelay && f.mode != config.ODoHModeDual) {
			continue
		}
		log.Infof("TLS: oDoH (%s) relay target ports: %v", f.name, f.relayPortList())
		f.relayClient = s.newRelayClient(f)
		if f.relayAllowPrivate {
			log.Warnf("TLS: oDoH (%s) relay allows private targets (relay_allow_private) — reachable by any client", f.name)
		}
		if f.relaySkipTLSVerify {
			log.Warnf("TLS: oDoH (%s) relay skips target certificate verification (relay_skip_tls_verify)", f.name)
		}
	}
	return s, nil
}

// newFamily resolves one transport family's block: serving mode and
// normalized endpoint paths.
func newFamily(proto, name string, c *Family) (*family, error) {
	switch c.Mode {
	case "", config.ODoHModeTarget, config.ODoHModeRelay, config.ODoHModeDual:
	default:
		return nil, fmt.Errorf("invalid %s mode %q", name, c.Mode)
	}
	normalize := func(p, def string) string {
		if p == "" {
			p = def
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		return p
	}
	ports := c.RelayAllowPorts
	if len(ports) == 0 {
		ports = config.DefaultODoHRelayAllowPorts
	}
	relayPorts := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		relayPorts[p] = struct{}{}
	}
	return &family{
		proto:              proto,
		name:               name,
		port:               c.Port,
		rides:              c.Rides,
		mode:               cmp.Or(c.Mode, config.ODoHModeTarget),
		targetPath:         normalize(c.TargetPath, config.DefaultODoHTargetPath),
		relayPath:          normalize(c.RelayPath, config.DefaultODoHRelayPath),
		configsPath:        normalize(c.ConfigsPath, config.DefaultODoHConfigsPath),
		relayAllowPrivate:  c.RelayAllowPrivate,
		relaySkipTLSVerify: c.RelaySkipTLSVerify,
		relayPorts:         relayPorts,
	}, nil
}

// relayPortList returns the family's target-port allowlist sorted for
// stable logs.
func (f *family) relayPortList() []int {
	out := make([]int, 0, len(f.relayPorts))
	for p := range f.relayPorts {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// seed decodes the configured hex HPKE key seed, or generates a random one.
func seed(hexSeed string) ([]byte, error) {
	if hexSeed == "" {
		s := make([]byte, keySeedSize)
		if _, err := rand.Read(s); err != nil {
			return nil, fmt.Errorf("generate oDoH seed: %w", err)
		}
		return s, nil
	}
	s, err := hex.DecodeString(hexSeed)
	if err != nil {
		return nil, fmt.Errorf("decode odoh key_seed: %w", err)
	}
	if len(s) < keySeedSize {
		return nil, fmt.Errorf("odoh key_seed too short: %d bytes, want at least %d", len(s), keySeedSize)
	}
	return s, nil
}

// TLS reports the resolved TLS-family state (zero value = family off).
func (s *Service) TLS() FamilyStatus { return s.familyStatus(s.tlsFamily) }

// QUIC reports the resolved QUIC-family state (zero value = family off).
func (s *Service) QUIC() FamilyStatus { return s.familyStatus(s.quicFamily) }

// TLCP reports the resolved TLCP-family state (zero value = family off).
func (s *Service) TLCP() FamilyStatus { return s.familyStatus(s.tlcpFamily) }

func (s *Service) familyStatus(f *family) FamilyStatus {
	if s == nil || f == nil {
		return FamilyStatus{}
	}
	return FamilyStatus{Enabled: true, Rides: f.rides, Port: f.port, Mode: f.mode, TargetPath: f.targetPath}
}

// Rotator returns the shared key rotator and its tick period (nil, 0 when
// rotation is off): the tls server ticks it from its startup errgroup so
// every family's readers see the fresh ring.
func (s *Service) Rotator() (*odohcrypto.Rotator, time.Duration) {
	if s == nil || s.rotator == nil {
		return nil, 0
	}
	return s.rotator, s.rotatePeriod
}

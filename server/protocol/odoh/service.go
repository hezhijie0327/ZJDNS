// The oDoH Service: the resolved per-family endpoints, the HPKE key
// identity shared by every family, and its construction.

package odoh

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	odohcrypto "zjdns/internal/odoh"
)

// Service holds the oDoH state: the resolved per-family endpoints and the
// HPKE identity (key ring, published configs, rotator) shared by every
// family.  Read-only after New except the rotator (mutex-protected).  The
// transports never see this type — the wiring hands them the middlewares
// and the standalone handler.
type Service struct {
	handler        edns.DNSHandler
	trustedProxies []*net.IPNet // proxy-header client-IP gate (nil = socket address only)

	dohFamily  *familyState // protocol.odoh — rides DoH or the standalone listener
	h3Family   *familyState // protocol.odoh3 — rides DoH3
	tlcpFamily *familyState // protocol.odoh_tlcp — rides HTTP-over-TLCP

	keys         *odohcrypto.KeyRing
	rotator      *odohcrypto.Rotator
	rotatePeriod time.Duration
	configs      []byte
}

// familyState is one transport family's resolved endpoint: serving mode,
// normalized paths, and the relay forwarding policy.  Read-only after New.
type familyState struct {
	proto       string // config.ProtoODOH / ProtoODOH3 / ProtoODOHTLCP — RequestMeta tag
	name        string // "odoh" / "odoh3" / "odoh_tlcp" — log identity
	port        string
	viaDOH      bool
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
	relayPorts map[int]struct{}
	// relayBlacklist is the compiled blacklisted_ips deny list — checked
	// against every candidate target address, never relaxed by the
	// private-targets opt-in.
	relayBlacklist []netip.Prefix
	// relayAllNonReserved admits every target port >= 1024 on top of the
	// allowlist (RelayPolicy.AllowNonReservedPorts).
	relayAllNonReserved bool
	// relayAllowAny lifts every address-class and port restriction
	// (RelayPolicy.AllowAnyTarget — the experiment switch; the
	// blacklisted_ips deny list still applies).
	relayAllowAny bool
	relayClient   *http.Client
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
		dst   **familyState
		cfgc  *Family
		proto string
		name  string
	}{
		{dst: &s.dohFamily, cfgc: &cfg.TLS, proto: config.ProtoODOH, name: "odoh"},
		{dst: &s.h3Family, cfgc: &cfg.QUIC, proto: config.ProtoODOH3, name: "odoh3"},
		{dst: &s.tlcpFamily, cfgc: &cfg.TLCP, proto: config.ProtoODOHTLCP, name: "odoh_tlcp"},
	} {
		if fam.cfgc.Port == "" {
			continue // family off
		}
		f, err := resolveFamily(fam.proto, fam.name, fam.cfgc)
		if err != nil {
			return nil, err
		}
		f.viaDOH = fam.cfgc.ViaDOH
		*fam.dst = f
	}
	if s.dohFamily == nil && s.h3Family == nil && s.tlcpFamily == nil {
		return s, nil
	}
	// One HPKE identity for every family: any target/dual family derives
	// the shared key pair once (a fixed seed reproduces the same keys —
	// restarts and families all converge on one logical target).
	for _, f := range []*familyState{s.dohFamily, s.h3Family, s.tlcpFamily} {
		if f == nil || (f.mode != config.ODoHModeTarget && f.mode != config.ODoHModeDual) {
			continue
		}
		seed, err := keySeed(cfg.KeySeed)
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
	for _, f := range []*familyState{s.dohFamily, s.h3Family, s.tlcpFamily} {
		if f == nil || (f.mode != config.ODoHModeRelay && f.mode != config.ODoHModeDual) {
			continue
		}
		if log.IsDebug() {
			log.Debugf("TLS: oDoH (%s) relay target ports: %v", f.name, f.allowPortList())
		}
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

// resolveFamily resolves one transport family's block: serving mode and
// normalized endpoint paths.
func resolveFamily(proto, name string, c *Family) (*familyState, error) {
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
	// The endpoint paths resolve from the grouped block (nil = defaults).
	var targetPath, relayPath, configsPath string
	if c.Paths != nil {
		targetPath, relayPath, configsPath = c.Paths.TargetPath, c.Paths.RelayPath, c.Paths.ConfigsPath
	}
	relayAllowPrivate := false
	relaySkipTLSVerify := false
	relayAllowAny := false
	ports := config.DefaultRelayAllowPorts
	allNonReserved := false
	var relayBlacklist []netip.Prefix
	if c.Relay != nil {
		relayAllowPrivate = c.Relay.AllowPrivateTargets
		relaySkipTLSVerify = c.Relay.SkipTLSVerify
		relayAllowAny = c.Relay.AllowAnyTarget
		// Explicit entries replace the default; the non-reserved switch
		// admits everything >= 1024 on top (both honored when both set —
		// the shared RelayPolicy semantics).
		if len(c.Relay.AllowPorts) > 0 {
			ports = c.Relay.AllowPorts
		}
		allNonReserved = c.Relay.AllowNonReservedPorts
		for _, raw := range c.Relay.BlacklistedIPs {
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				if ip, ipErr := netip.ParseAddr(raw); ipErr == nil {
					pfx = netip.PrefixFrom(ip, ip.BitLen())
				} else {
					return nil, fmt.Errorf("parsing relay blacklisted_ips entry %q: %w", raw, err)
				}
			}
			relayBlacklist = append(relayBlacklist, pfx)
		}
	}
	relayPorts := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		relayPorts[p] = struct{}{}
	}
	return &familyState{
		proto:               proto,
		name:                name,
		port:                c.Port,
		viaDOH:              c.ViaDOH,
		mode:                cmp.Or(c.Mode, config.ODoHModeTarget),
		targetPath:          normalize(targetPath, config.DefaultODoHTargetPath),
		relayPath:           normalize(relayPath, config.DefaultODoHRelayPath),
		configsPath:         normalize(configsPath, config.DefaultODoHConfigsPath),
		relayAllowPrivate:   relayAllowPrivate,
		relaySkipTLSVerify:  relaySkipTLSVerify,
		relayPorts:          relayPorts,
		relayAllNonReserved: allNonReserved,
		relayAllowAny:       relayAllowAny,
		relayBlacklist:      relayBlacklist,
	}, nil
}

// allowsTargetPort reports whether the relay may forward to port p:
// every port under allow_any_target, the explicit allowlist, or any
// non-reserved port under the switch.
func (f *familyState) allowsTargetPort(p int) bool {
	if f.relayAllowAny {
		return true
	}
	if _, allowed := f.relayPorts[p]; allowed {
		return true
	}
	return f.relayAllNonReserved && p >= 1024
}

// allowPortList returns the family's target-port allowlist sorted for
// stable logs.
func (f *familyState) allowPortList() []int {
	out := make([]int, 0, len(f.relayPorts))
	for p := range f.relayPorts {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// keySeed decodes the configured hex HPKE key seed, or generates a random
// one.
func keySeed(hexSeed string) ([]byte, error) {
	if hexSeed == "" {
		seed := make([]byte, keySeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, fmt.Errorf("generate oDoH seed: %w", err)
		}
		return seed, nil
	}
	seed, err := hex.DecodeString(hexSeed)
	if err != nil {
		return nil, fmt.Errorf("decode odoh key_seed: %w", err)
	}
	if len(seed) < keySeedSize {
		return nil, fmt.Errorf("odoh key_seed too short: %d bytes, want at least %d", len(seed), keySeedSize)
	}
	return seed, nil
}

// TLSStatus reports the resolved TLS-family state (zero value = family
// off).  Nil-safe: a service the wiring never built reports off.
func (s *Service) TLSStatus() FamilyStatus {
	if s == nil {
		return FamilyStatus{}
	}
	return s.familyStatus(s.dohFamily)
}

// QUICStatus reports the resolved QUIC-family state (zero value = family
// off).  Nil-safe.
func (s *Service) QUICStatus() FamilyStatus {
	if s == nil {
		return FamilyStatus{}
	}
	return s.familyStatus(s.h3Family)
}

// TLCPStatus reports the resolved TLCP-family state (zero value = family
// off).  Nil-safe.
func (s *Service) TLCPStatus() FamilyStatus {
	if s == nil {
		return FamilyStatus{}
	}
	return s.familyStatus(s.tlcpFamily)
}

func (s *Service) familyStatus(f *familyState) FamilyStatus {
	if f == nil {
		return FamilyStatus{}
	}
	return FamilyStatus{Enabled: true, ViaDOH: f.viaDOH, Port: f.port, Mode: f.mode, TargetPath: f.targetPath}
}

// KeyRotation returns the shared key rotator and its tick period (nil, 0
// when rotation is off): the wiring ticks it from a background task so
// every family's readers see the fresh ring.
func (s *Service) KeyRotation() (*odohcrypto.Rotator, time.Duration) {
	if s == nil || s.rotator == nil {
		return nil, 0
	}
	return s.rotator, s.rotatePeriod
}

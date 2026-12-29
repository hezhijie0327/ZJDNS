// The ODoH Service: the resolved per-family endpoints, the HPKE key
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
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	odohcrypto "zjdns/internal/odoh"
	"zjdns/internal/stats"
)

// Service holds the ODoH state: the resolved per-family endpoints and the
// HPKE identity (key ring, published configs, rotator) shared by every
// family.  Read-only after New except the rotator (mutex-protected).  The
// transports never see this type — the wiring hands them the middlewares
// and the standalone handler.
type Service struct {
	handler        edns.DNSHandler
	trustedProxies []*net.IPNet // proxy-header client-IP gate (nil = socket address only)

	dohFamily  *familyState // the TLS family — rides DoH or the standalone listener
	h3Family   *familyState // the QUIC family — rides DoH3
	tlcpFamily *familyState // the TLCP family — rides HTTP-over-TLCP

	keys         *odohcrypto.KeyRing
	rotator      *odohcrypto.Rotator
	rotatePeriod time.Duration
	configs      []byte
	// relayStats is the stats sink for relay-role exchanges (nil = relay
	// traffic unrecorded); installed by the wiring before Start.
	relayStats RelayRecorder
}

// RelayRecorder is the stats sink for relay-role exchanges — the cache
// store's RecordRequest (the journal); the opaque relay payload never
// reaches the middleware chain, so the relay records itself.
type RelayRecorder interface {
	RecordRequest(r *stats.RequestRecord)
}

// familyState is one transport family's resolved endpoint: serving mode,
// normalized paths, and the relay forwarding policy.  Read-only after New.
// relayTargets is the family's compiled destination gate
// (config.RelayPolicy.Compile) — address classes, the addresses.deny list and the
// port allowlist, one vocabulary with the anonymized DNSCrypt relay.
type familyState struct {
	proto       string // config.ProtoODoH / ProtoODoH3 / ProtoODoHTLCP — RequestMeta tag
	name        string // "odoh" / "odoh3" / "odoh-tlcp" — log identity
	relayLabel  string // "odoh-relay" / "odoh3-relay" / "odoh-tlcp-relay" — the relay role's journal label
	port        string
	viaDOH      bool
	mode        string
	targetPath  string
	relayPath   string
	configsPath string
	// relayTargets is the family's compiled relay destination gate — always
	// non-nil (resolveFamily defaults an empty relay block to the compiled
	// fail-closed posture): the address-class gate, the addresses.deny list
	// and the port allowlist in one shared compiled form.
	relayTargets *config.CompiledRelayPolicy
	// relaySkipTLSVerify disables target certificate verification on the
	// relay-to-target hop (baked into relayClient's transport at New).
	relaySkipTLSVerify bool
	relayClient        *http.Client
}

// keySeedSize is the minimum ODoH HPKE seed length (X25519 scalar).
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
		{dst: &s.dohFamily, cfgc: &cfg.TLS, proto: config.ProtoODoH, name: "odoh"},
		{dst: &s.h3Family, cfgc: &cfg.QUIC, proto: config.ProtoODoH3, name: "odoh3"},
		{dst: &s.tlcpFamily, cfgc: &cfg.TLCP, proto: config.ProtoODoHTLCP, name: "odoh-tlcp"},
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
			return nil, fmt.Errorf("generate ODoH key pair: %w", err)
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
			if log.IsDebug() {
				log.Debugf("TLS: ODoH key rotation every %s (overlap %s)", cfg.RotatePeriod, overlap)
			}
		}
		if log.IsDebug() {
			log.Debugf("TLS: ODoH target key ready (key_id %x)", kp.KeyID())
		}
		break // the identity is shared — build it once
	}
	// Per-family relay forwarding clients (the destination-policy startup
	// logs live in resolveFamily, next to the policy compilation).
	for _, f := range []*familyState{s.dohFamily, s.h3Family, s.tlcpFamily} {
		if f == nil || (f.mode != config.ODoHModeRelay && f.mode != config.ODoHModeDual) {
			continue
		}
		f.relayClient = s.newRelayClient(f)
	}
	return s, nil
}

// resolveFamily resolves one transport family's block: serving mode,
// normalized endpoint paths, and the compiled relay destination policy.
func resolveFamily(proto, name string, c *Family) (*familyState, error) {
	switch c.Mode {
	case "", config.ODoHModeTarget, config.ODoHModeRelay, config.ODoHModeDual:
	default:
		return nil, fmt.Errorf("invalid %s mode %q", name, c.Mode)
	}
	normalize := zdnsutil.NormalizeHTTPPath
	// The endpoint paths resolve from the grouped block (nil = defaults).
	var targetPath, relayPath, configsPath string
	if c.Paths != nil {
		targetPath, relayPath, configsPath = c.Paths.TargetPath, c.Paths.RelayPath, c.Paths.ConfigsPath
	}
	// The destination policy compiles from the family's relay block (nil
	// block = the defaults).  A relay is reachable by any client, so the
	// policy is strict by default: public targets only, 443 only —
	// fail-closed — with private targets by explicit opt-in (otherwise
	// the relay is a door into the operator's own network).
	relayCfg := c.Relay
	if relayCfg == nil {
		relayCfg = &config.RelayPolicy{}
	}
	targets, err := relayCfg.Compile()
	if err != nil {
		return nil, err
	}
	mode := cmp.Or(c.Mode, config.ODoHModeTarget)
	if mode == config.ODoHModeRelay || mode == config.ODoHModeDual {
		if log.IsDebug() {
			ports := []config.RelayPort(nil)
			if relayCfg.Ports != nil {
				ports = relayCfg.Ports.Allow
			}
			if len(ports) == 0 {
				for _, p := range config.DefaultRelayAllowPorts {
					ports = append(ports, config.RelayPort{Lo: uint16(p), Hi: uint16(p)}) //nolint:gosec // G115: the package default (443)
				}
			}
			log.Debugf("TLS: ODoH (%s) relay target ports: %v", name, ports)
		}
		if relayAdmitsPrivate(relayCfg) {
			log.Warnf("TLS: ODoH (%s) relay allows private targets (addresses.allow lists a private or loopback prefix) — reachable by any client", name)
		}
		if relayCfg.SkipTLSVerify {
			log.Warnf("TLS: ODoH (%s) relay skips target certificate verification (skip_tls_verify)", name)
		}
	}
	return &familyState{
		proto:              proto,
		name:               name,
		relayLabel:         name + "-relay",
		port:               c.Port,
		viaDOH:             c.ViaDOH,
		mode:               mode,
		targetPath:         normalize(targetPath, config.DefaultODoHTargetPath),
		relayPath:          normalize(relayPath, config.DefaultODoHRelayPath),
		configsPath:        normalize(configsPath, config.DefaultODoHConfigsPath),
		relayTargets:       targets,
		relaySkipTLSVerify: relayCfg.SkipTLSVerify,
	}, nil
}

// relayAdmitsPrivate reports whether the policy's target allowlist
// admits private or loopback space — the warning-worthy relaxation (a
// relay is reachable by any client, so a listed lab prefix is a door
// into the operator's own network).  Entries parse — Compile ran above.
func relayAdmitsPrivate(p *config.RelayPolicy) bool {
	if p.Addresses == nil {
		return false
	}
	for _, raw := range p.Addresses.Allow {
		a, err := netip.ParseAddr(raw)
		if err == nil {
			if a.IsLoopback() || a.IsPrivate() {
				return true
			}
			continue
		}
		if pfx, pfxErr := netip.ParsePrefix(raw); pfxErr == nil {
			if a := pfx.Addr(); a.IsLoopback() || a.IsPrivate() {
				return true
			}
		}
	}
	return false
}

// keySeed decodes the configured hex HPKE key seed, or generates a random
// one.
func keySeed(hexSeed string) ([]byte, error) {
	if hexSeed == "" {
		seed := make([]byte, keySeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, fmt.Errorf("generate ODoH seed: %w", err)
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

// SetRelayRecorder installs the stats sink for relay-role exchanges.  Must
// be called before the listener serves.
func (s *Service) SetRelayRecorder(r RelayRecorder) {
	s.relayStats = r
}

// recordRelay writes one relay-role outcome to the journal under the
// family's relay label: ResultRelayed for an exchange forwarded back,
// ResultBlocked / ResultRejected / ResultError per rejection kind.  The
// record carries no qname and Rcode -1 — the payload is opaque, there is no
// DNS message of ours to describe.
func (s *Service) recordRelay(f *familyState, result string, start time.Time) {
	if s.relayStats == nil {
		return
	}
	rec := stats.AcquireRequestRecord()
	rec.Protocol = f.relayLabel
	rec.Result = result
	rec.Elapsed = time.Since(start)
	rec.Rcode = -1
	s.relayStats.RecordRequest(rec)
	stats.ReleaseRequestRecord(rec)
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

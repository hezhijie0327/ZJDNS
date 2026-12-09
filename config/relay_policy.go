// The compiled relay destination policy: RelayPolicy parsed once for the
// relay hot path.  Both relay roles (the Anonymized DNSCrypt relay,
// draft-denis-dprive-dnscrypt §10, and the oDoH relay, RFC 9230) consume
// this one compiled form — address gate, deny list, and port gate — so
// their destination policies cannot drift, and a future relay role
// compiles the same vocabulary and inherits the same semantics.

package config

import (
	"fmt"
	"net/netip"
)

// CompiledRelayPolicy is RelayPolicy compiled for the relay hot path: the
// blacklisted_ips deny list and the resolved target-port set pre-parsed at
// construction (Compile), the address-class gate folded to the policy's
// relaxation level.
type CompiledRelayPolicy struct {
	blacklist        []netip.Prefix
	ports            map[uint16]struct{}
	nonReservedPorts bool
	anyTarget        bool
	privateTargets   bool
}

// relayNonReservedPortFloor is the first non-reserved TCP/UDP port
// admitted by allow_non_reserved_ports.
const relayNonReservedPortFloor = 1024

// relayDefaultGate is CheckRelayTarget's nil-policy posture (public global
// unicast only); relayPrivateGate is the allow_private_targets posture
// (loopback and RFC 1918 / ULA admitted, the §10.3 special-use table and
// the always-reject classes stay).  Shared values so CheckAddress never
// allocates per packet.
var (
	relayDefaultGate = &RelayPolicy{}
	relayPrivateGate = &RelayPolicy{AllowPrivateTargets: true}
)

// Compile compiles the declarative policy into the runtime target gate.
// A nil policy compiles to nil — the caller's relay is not mounted, and
// the nil result is its signal to keep the relay path disabled.  An empty
// allow_ports list resolves to DefaultRelayAllowPorts (443 only —
// fail-closed); allow_ports entries must be real port numbers;
// blacklisted_ips entries parse as CIDR prefixes or bare IPs.
func (p *RelayPolicy) Compile() (*CompiledRelayPolicy, error) {
	if p == nil {
		return nil, nil //nolint:nilnil // relay not mounted: valid configuration, not an error
	}
	ports := p.AllowPorts
	if len(ports) == 0 {
		ports = DefaultRelayAllowPorts
	}
	c := &CompiledRelayPolicy{
		ports:            make(map[uint16]struct{}, len(ports)),
		nonReservedPorts: p.AllowNonReservedPorts,
		anyTarget:        p.AllowAnyTarget,
		privateTargets:   p.AllowPrivateTargets,
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("allow_ports entry %d is not a port number", port)
		}
		c.ports[uint16(port)] = struct{}{}
	}
	for _, raw := range p.BlacklistedIPs {
		pfx, err := parseRelayBlacklistEntry(raw)
		if err != nil {
			return nil, fmt.Errorf("parsing blacklisted_ips entry %q: %w", raw, err)
		}
		c.blacklist = append(c.blacklist, pfx)
	}
	return c, nil
}

// parseRelayBlacklistEntry resolves one blacklisted_ips entry to a masked
// prefix: a CIDR prefix, or a bare IP as its single-host prefix.
func parseRelayBlacklistEntry(raw string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP or CIDR prefix: %w", err)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CheckAddress applies the address-class gate to one candidate target:
// every address under allow_any_target (the experiment switch), else the
// shared gate at the policy's relaxation level — public global unicast by
// default, loopback and RFC 1918 / ULA lab nets additionally under
// allow_private_targets, the §10.3 special-use table and the always-reject
// classes (unspecified, multicast, link-local) never.  The returned error
// is the shared gate's denial (reason + address) for the relay's own
// wrapping.
func (c *CompiledRelayPolicy) CheckAddress(ip netip.Addr) error {
	if c.anyTarget {
		return nil
	}
	gate := relayDefaultGate
	if c.privateTargets {
		gate = relayPrivateGate
	}
	return CheckRelayTarget(ip, gate)
}

// IsBlacklisted reports whether ip falls inside a blacklisted_ips prefix —
// the deny list that wins over every relaxation.
func (c *CompiledRelayPolicy) IsBlacklisted(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, pfx := range c.blacklist {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// PortAllowed reports whether the relay may forward to port: every port
// under allow_any_target, else the resolved allowlist, else any
// non-reserved port under allow_non_reserved_ports.
func (c *CompiledRelayPolicy) PortAllowed(port uint16) bool {
	if c.anyTarget {
		return true
	}
	if _, ok := c.ports[port]; ok {
		return true
	}
	return c.nonReservedPorts && port >= relayNonReservedPortFloor
}

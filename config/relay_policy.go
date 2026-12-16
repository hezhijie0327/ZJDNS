// The compiled relay destination policy: RelayPolicy parsed once for the
// relay hot path.  Both relay roles (the Anonymized DNSCrypt relay,
// draft-denis-dnscrypt §10, and the ODoH relay, RFC 9230) consume this
// one compiled form — deny lists, allow lists, and the fail-closed port
// default — so their destination policies cannot drift, and a future
// relay role compiles the same vocabulary and inherits the same
// semantics.

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// RelayPolicy is the shared relay forwarding policy: what a relay may
// forward to.  ODoH (RFC 9230) and the Anonymized DNSCrypt relay
// (draft-denis-dprive-dnscrypt §10) consume the same vocabulary — the
// gates differ only by transport: skip_tls_verify applies to the ODoH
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
	// hop (ODoH only).  Client privacy is unaffected either way — the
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

// CompiledRelayPolicy is RelayPolicy compiled for the relay hot path: the
// address and port lists pre-parsed at construction (Compile), the
// always-rejected address floor folded in.  portAllow holds EXPLICIT
// allow entries only — the fail-closed default (443) lives in
// posture so an explicit allow entry is always distinguishable from
// the posture it replaces (the ACL's allow list is explicit entries, never
// implicit defaults).
type CompiledRelayPolicy struct {
	portAllow     []relayPortRange
	portDeny      []relayPortRange
	posture       []relayPortRange // the fail-closed default (443)
	explicitAllow bool
	addrAllow     []netip.Prefix
	addrDeny      []netip.Prefix
}

// relayPortRange is one compiled inclusive port range.
type relayPortRange struct{ lo, hi uint16 }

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

// relayPortIn reports whether port falls inside any of the ranges.
func relayPortIn(ranges []relayPortRange, port uint16) bool {
	for _, r := range ranges {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

// Compile compiles the declarative policy into the runtime target gate.
// A nil policy compiles to nil — the caller's relay is not mounted, and
// the nil result is its signal to keep the relay path disabled.  An empty
// ports.allow list resolves to DefaultRelayAllowPorts (443 only —
// fail-closed); port entries must be real port numbers or ranges;
// address entries parse as CIDR prefixes or bare IPs.
func (p *RelayPolicy) Compile() (*CompiledRelayPolicy, error) {
	if p == nil {
		return nil, nil //nolint:nilnil // relay not mounted: valid configuration, not an error
	}
	c := &CompiledRelayPolicy{
		posture: make([]relayPortRange, 0, len(DefaultRelayAllowPorts)),
	}
	// Explicit allow entries only — the fail-closed default compiles into
	// posture, never into the allow set (an explicit allow entry must stay
	// distinguishable from the posture it replaces, so a deny entry can
	// still refuse the default 443).
	if p.Ports != nil && len(p.Ports.Allow) > 0 {
		allow, err := relayPortRanges(p.Ports.Allow)
		if err != nil {
			return nil, err
		}
		c.explicitAllow = true
		c.portAllow = allow
	}
	if p.Ports != nil {
		deny, err := relayPortRanges(p.Ports.Deny)
		if err != nil {
			return nil, err
		}
		c.portDeny = deny
	}
	for _, port := range DefaultRelayAllowPorts {
		c.posture = append(c.posture, relayPortRange{uint16(port), uint16(port)}) //nolint:gosec // G115: the package's own fail-closed default (443)
	}
	if p.Addresses != nil {
		for _, raw := range p.Addresses.Allow {
			pfx, err := parseRelayPrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("parsing addresses.allow entry %q: %w", raw, err)
			}
			c.addrAllow = append(c.addrAllow, pfx)
		}
		for _, raw := range p.Addresses.Deny {
			pfx, err := parseRelayPrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("parsing addresses.deny entry %q: %w", raw, err)
			}
			c.addrDeny = append(c.addrDeny, pfx)
		}
	}
	return c, nil
}

// relayPortRanges validates and converts declared entries to compiled
// ranges (the JSON decode path already validated; this also covers
// programmatically constructed policies).
func relayPortRanges(entries []RelayPort) ([]relayPortRange, error) {
	out := make([]relayPortRange, len(entries))
	for i, e := range entries {
		if e.Lo < 1 || e.Lo > e.Hi {
			return nil, fmt.Errorf("relay port entry %s is not a valid port range (1-65535, lo <= hi)", e.String())
		}
		out[i] = relayPortRange{lo: e.Lo, hi: e.Hi}
	}
	return out, nil
}

// parseRelayPrefix resolves one address entry to a masked prefix: a CIDR
// prefix, or a bare IP as its single-host prefix.
func parseRelayPrefix(raw string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("not an IP or CIDR prefix: %w", err)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CheckAddress applies the destination policy to one candidate target.
// The conflict semantics are the ACL's (middleware.ACL), allow wins: an
// allow-listed prefix admits the address outright — private, loopback,
// CGN and the other §10.3 special-use ranges included.  An explicit
// allow entry IS the explicit risk acceptance (an operator declaring
// 100.64.0.0/10 reachable declares it for every relay client; the deny
// list cannot veto it — list the exception inside allow instead).
// Otherwise: a deny entry refuses, then the default posture — public
// global unicast only, the §10.3 special-use table and the private /
// loopback ranges rejected — and a non-empty allow list default-denies
// everything it did not list.
// That default posture is the one deliberate divergence from the ACL:
// an unconfigured relay stays fail-closed (it must not become a
// public-internet port prober).  The returned error is the gate's
// denial (reason + address) for the relay's own wrapping.
func (c *CompiledRelayPolicy) CheckAddress(ip netip.Addr) error {
	ip = ip.Unmap()
	if prefixContains(c.addrAllow, ip) {
		return nil
	}
	if prefixContains(c.addrDeny, ip) {
		return relayTargetDeniedError{ip: ip, reason: "denied by the relay deny list"}
	}
	if len(c.addrAllow) > 0 {
		return relayTargetDeniedError{ip: ip, reason: "not in the relay target allow list"}
	}
	if err := checkRelayFloor(ip); err != nil {
		return err
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return relayTargetDeniedError{ip: ip, reason: "private address (list it under addresses.allow)"}
	}
	return nil
}

// PortAllowed reports whether the relay may forward to port — allow
// wins, ACL-style: an explicitly allow-listed port passes even a deny
// entry (the deny list shapes the default posture, not an explicit allow
// entry).  Otherwise: a deny entry refuses, then an explicit allowlist
// default-denies its unlisted ports, then the default 443 posture.
func (c *CompiledRelayPolicy) PortAllowed(port uint16) bool {
	if relayPortIn(c.portAllow, port) {
		return true
	}
	if relayPortIn(c.portDeny, port) {
		return false
	}
	if c.explicitAllow {
		return false
	}
	return relayPortIn(c.posture, port)
}

// RelayOverlapEntries lists the policy's allow entries that override a
// deny entry under the allow-wins semantics: port ranges intersecting a
// deny range, and address prefixes nesting (or nested in) a deny prefix
// — CIDR blocks nest or are disjoint, so mutual containment of the
// boundary addresses is exact.  Returned for the startup warning (the
// ACL's OverlapEntries relay-side twin): an intentional exception is
// fine, but a silently neutralised deny entry should be visible.
func RelayOverlapEntries(p *RelayPolicy) []string {
	if p == nil {
		return nil
	}
	var overlaps []string
	if p.Ports != nil {
		for _, a := range p.Ports.Allow {
			for _, d := range p.Ports.Deny {
				if a.Lo <= d.Hi && d.Lo <= a.Hi {
					overlaps = append(overlaps, "ports "+a.String()+" overrides deny "+d.String())
				}
			}
		}
	}
	if p.Addresses != nil {
		for _, a := range p.Addresses.Allow {
			aPfx, errA := parseRelayPrefix(a)
			if errA != nil {
				continue // invalid entries are Compile/validate errors, not overlaps
			}
			for _, d := range p.Addresses.Deny {
				dPfx, errD := parseRelayPrefix(d)
				if errD != nil {
					continue
				}
				if aPfx.Contains(dPfx.Addr()) || dPfx.Contains(aPfx.Addr()) {
					overlaps = append(overlaps, "addresses "+aPfx.String()+" overrides deny "+dPfx.String())
				}
			}
		}
	}
	return overlaps
}

// prefixContains reports whether ip falls inside any of the prefixes.
func prefixContains(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

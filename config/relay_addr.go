// The shared relay target-address floor: ONE implementation consumed by
// both relay roles (the Anonymized DNSCrypt relay, draft-denis-dprive-
// dnscrypt §10.3, and the ODoH relay, RFC 9230) through
// CompiledRelayPolicy, so their destination policies cannot drift.  The
// semantics follow the draft's relay MUST list, applied to the DEFAULT
// posture (no allow entry matched the target — an explicit
// addresses.allow entry admits its addresses outright, ACL allow-wins):
//
//   - always rejected by the default posture: invalid, unspecified,
//     multicast, link-local, and the §10.3 special-use table
//     (documentation, benchmarking, shared address space, reserved,
//     IETF protocol assignments, deprecated 6to4, AS112) — unroutable
//     or locally-ranged by definition; an explicit allow entry admits
//     such an address outright (the operator's declared risk
//     acceptance), and there is no blanket experiment switch;
//   - rejected by the default posture unless the target allowlist
//     admits them: loopback and RFC 1918 / ULA lab nets
//     (relay.addresses.allow entries — the explicit opt-in; loopback
//     inclusion is what makes single-host interop loops testable).

package config

import (
	"net/netip"
)

// relayTargetDeniedError is the shared gate's rejection (the address and the
// gate reason; the relay layers wrap it with its own target context).
type relayTargetDeniedError struct {
	ip     netip.Addr
	reason string
}

// relaySpecialUseTargetPrefixes is the §10.3 special-use table, rejected
// under the DEFAULT posture — an explicit addresses.allow entry admits its
// addresses outright (CompiledRelayPolicy.CheckAddress runs the allow check
// before this floor; there is no blanket experiment switch).
var relaySpecialUseTargetPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // this network (0.0.0.0 itself is caught by IsUnspecified)
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation TEST-NET-1 (RFC 5737 §3.1)
	netip.MustParsePrefix("198.51.100.0/24"), // documentation TEST-NET-2 (RFC 5737 §3.2)
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation TEST-NET-3 (RFC 5737 §3.3)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation (RFC 3849 §2)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544 Appendix C.2.2)
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking (RFC 5180 §8)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space / CGN (RFC 6598 §7)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, formerly class E (RFC 1112 §4)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890 registry)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 relay anycast (RFC 7526)
	netip.MustParsePrefix("192.175.48.0/24"), // AS112 anycast service (RFC 7534)
	netip.MustParsePrefix("2002::/16"),       // 6to4, deprecated (RFC 7526)
}

func (e relayTargetDeniedError) Error() string {
	return e.reason + ": " + e.ip.String()
}

// IsSpecialUseRelayTarget reports whether ip falls inside one of the
// §10.3 special-use ranges — rejected under the default posture, admitted
// by an explicit addresses.allow entry (allow runs before the floor).
func IsSpecialUseRelayTarget(ip netip.Addr) bool {
	for _, pfx := range relaySpecialUseTargetPrefixes {
		if pfx.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// checkRelayFloor applies the always-rejected address floor of the
// default posture to one candidate target: invalid, unspecified,
// multicast, link-local and the §10.3 special-use table.  A nil error
// sends the candidate on to the private/loopback half of the default
// posture (CompiledRelayPolicy.CheckAddress).
func checkRelayFloor(ip netip.Addr) error {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return relayTargetDeniedError{ip: ip, reason: "not a routable unicast address"}
	}
	if IsSpecialUseRelayTarget(ip) {
		return relayTargetDeniedError{ip: ip, reason: "special-use range (draft §10.3)"}
	}
	return nil
}

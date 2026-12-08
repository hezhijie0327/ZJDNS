// The shared relay target-address gate: ONE implementation consumed by
// both relay roles (the Anonymized DNSCrypt relay, draft-denis-dprive-
// dnscrypt §10.3, and the oDoH relay, RFC 9230) so their destination
// policies cannot drift.  The semantics follow the draft's relay MUST
// list — the stricter of the two roles' historical behaviors:
//
//   - always rejected: invalid, unspecified, multicast, link-local, and
//     the §10.3 special-use table (documentation, benchmarking, shared
//     address space, reserved, IETF protocol assignments, deprecated
//     6to4, AS112) — unroutable or locally-ranged by definition, NOT
//     merely private, so the private-targets opt-in never admits them;
//   - rejected unless allow_private_targets: loopback and RFC 1918 / ULA
//     lab nets (the explicit opt-in — loopback included, which is what
//     makes single-host interop loops testable).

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

// relaySpecialUseTargetPrefixes is the §10.3 special-use table: always
// rejected, regardless of the private-targets opt-in.  Mirrored from the
// anonymized DNSCrypt relay's reference behavior.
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
// §10.3 special-use ranges — always rejected for a relay target,
// regardless of the private-targets opt-in.
func IsSpecialUseRelayTarget(ip netip.Addr) bool {
	for _, pfx := range relaySpecialUseTargetPrefixes {
		if pfx.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// CheckRelayTarget applies the shared relay destination policy to one
// candidate address.  A nil error admits the dial; the error text is the
// gate's reason for the relay's own logging.  nil policy = the defaults
// (public unicast only, outside the §10.3 table).
func CheckRelayTarget(ip netip.Addr, policy *RelayPolicy) error {
	allowPrivate := policy != nil && policy.AllowPrivateTargets
	allowAny := policy != nil && policy.AllowAnyTarget
	if !allowAny {
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			return relayTargetDeniedError{ip: ip, reason: "not a routable unicast address"}
		}
		if IsSpecialUseRelayTarget(ip) {
			return relayTargetDeniedError{ip: ip, reason: "special-use range (draft §10.3)"}
		}
	}
	if !allowPrivate && !allowAny && (ip.IsLoopback() || ip.IsPrivate()) {
		return relayTargetDeniedError{ip: ip, reason: "private address (allow_private_targets opts in)"}
	}
	return nil
}

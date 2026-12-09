// The anonymized relay's ordered target gate chain: every validation the
// reference performs, as one slice — order is rejection precedence, and a
// new gate appends (or splices where its precedence belongs) instead of
// growing an if-sequence inside the exchange.

package dnscrypt

import (
	"bytes"
	"fmt"
	"net/netip"
	"zjdns/config"
)

// relayCheck carries one exchange's gate inputs, parsed once from the wire.
type relayCheck struct {
	target netip.Addr
	port   uint16
	inner  []byte
	r      *relayConfig
}

// relayGate is one ordered validation step; check returns the rejection
// reason (a Debug-log fragment) or "" when the exchange passes.
type relayGate struct {
	name  string
	check func(*relayCheck) string
}

// defaultRelayGates builds the standard chain.
func defaultRelayGates() []relayGate {
	return []relayGate{
		{"target-address", func(c *relayCheck) string {
			// The shared compiled gate: deny list, the always-rejected
			// §10.3 floor, and the target allowlist — the error IS the
			// reason (denied-by-deny-list vs special-use vs not-in-allow).
			if err := c.r.policy.CheckAddress(c.target); err != nil {
				return fmt.Sprintf("target denied by the destination policy: %v", err)
			}
			return ""
		}},
		{"target-port", func(c *relayCheck) string {
			if !c.r.policy.PortAllowed(c.port) {
				return fmt.Sprintf("target port %d forbidden", c.port)
			}
			return ""
		}},
		{"not-self", func(c *relayCheck) string {
			if c.r.isSelf(c.target, c.port) {
				return fmt.Sprintf("target %s:%d is this server (would relay to self)", c.target, c.port)
			}
			return ""
		}},
		{"inner-size", func(c *relayCheck) string {
			if len(c.inner) < relayMinInnerQuerySize || len(c.inner) > config.DefaultDNSCryptRelayMaxPacketSize {
				return fmt.Sprintf("unexpected encapsulated query length %d", len(c.inner))
			}
			return ""
		}},
		{"quic-confusion", func(c *relayCheck) string {
			if len(c.inner) > len(quicV1Magic) && bytes.Equal(c.inner[:len(quicV1Magic)], quicV1Magic[:]) {
				return "QUIC protocol confusion"
			}
			return ""
		}},
		{"nested-relay", func(c *relayCheck) string {
			if startsRelayQuery(c.inner) {
				return "nested relay query (loop)"
			}
			return ""
		}},
	}
}

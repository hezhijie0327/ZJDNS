// The poison-validation seam: the recursive walk validates every authority
// response through this interface.  defense.Detector is the production
// implementation; alternate validators (no-op, reputation-backed, or a
// future consensus detector) satisfy the same shape without touching the
// walk.

package resolver

import (
	"zjdns/server/defense"

	"codeberg.org/miekg/dns"
)

// PoisonDetector validates one authority response against the zone it came
// from (zone-authority cross-validation).
type PoisonDetector interface {
	// Validate returns the verdict for one response.
	Validate(zone, queryName string, response *dns.Msg) defense.Verdict
	// IsPoisonedByTLD is the CNAME-chain tail check (verdict delegated on
	// the full QNAME).
	IsPoisonedByTLD(response *dns.Msg, queryName string) bool
}

// compile-time: the production detector satisfies the seam.
var _ PoisonDetector = (*defense.Detector)(nil)

// Resolver-side defaults: the forward DNSSEC validation wall-clock budget
// and the forwarding upstream failure latch.  Kept apart from defaults_dns.go
// so the resolver fix set owns one constants file.

package config

import "time"

const (
	// DefaultDNSSECValidationTimeout is the wall-clock deadline for one
	// response's forward DNSSEC chain validation (ValidateResponse), derived
	// from the caller's context: a validation whose auxiliary DS/DNSKEY
	// lookups stall past it is aborted and reported as a validator limit —
	// never as a DNSSEC Bogus verdict.  5s bounds the 100-lookup × 9s-per-
	// lookup worst case (replayed deep delegation chains) to one per-query
	// budget instead of ~15 minutes of held goroutine.
	DefaultDNSSECValidationTimeout = 5 * time.Second

	// DefaultUpstreamFailureThreshold is the consecutive-failure count after
	// which a forwarding upstream enters the failure cooldown: one dead
	// upstream must not cost every query a goroutine and a socket dial held
	// to the full query timeout.  A server that answers clears the count.
	DefaultUpstreamFailureThreshold = 3

	// DefaultUpstreamFailureCooldown is how long a latched upstream is
	// skipped by the forwarding fan-out when at least one healthy primary
	// remains.  After it elapses the server is retried, so it heals without
	// a restart.
	DefaultUpstreamFailureCooldown = 10 * time.Second
)

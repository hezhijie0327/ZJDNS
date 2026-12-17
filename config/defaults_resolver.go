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

	// RFC 5011 trust anchor rollover timers (dnssec.AnchorTracker).
	// DefaultAnchorAddHoldDown is the §2.4.1 add hold-down: 30 days or the
	// expiration of the first RRset's TTL, whichever is greater.
	DefaultAnchorAddHoldDown = 30 * 24 * time.Hour
	// DefaultAnchorRemoveHoldDown is the §2.4.2 bookkeeping purge window for
	// revoked keys (removal never affects security).
	DefaultAnchorRemoveHoldDown = 30 * 24 * time.Hour
	// §2.3 active refresh bounds:
	// queryInterval = MAX(1h, MIN(15d, ½ OrigTTL, ½ RRSIG expiration)).
	DefaultAnchorRefreshMin = time.Hour
	DefaultAnchorRefreshMax = 15 * 24 * time.Hour
	// retryTime = MAX(1h, MIN(1d, 10% OrigTTL, 10% expiration interval)).
	DefaultAnchorRefreshRetryMax = 24 * time.Hour
	// DefaultAnchorRefreshTick is the server task cadence that checks the
	// §2.3 deadline and triggers a root DNSKEY query when it is overdue.
	DefaultAnchorRefreshTick = time.Hour
	// DefaultAnchorQueryTimeout bounds one refresh task's root DNSKEY query.
	DefaultAnchorQueryTimeout = 30 * time.Second
)

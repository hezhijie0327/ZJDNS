// The package's sentinel errors and the RFC 8914 Extended DNS Error codes
// they map to.

package dnssec

import (
	"errors"
	"zjdns/internal/ede"

	"codeberg.org/miekg/dns"
)

// EDEZJDNSValidationLimit is the ZJDNS private-use EDE (RFC 8914 §5.2
// reserved range) reported when a response's local validation gives up on
// its work budget or wall-clock deadline — a limit of the validator, never
// a verdict about the data.  Sits next to edns.EDEZJDNSFallback (65280) in
// the same private block; canonical value and registry entry live in
// internal/ede (the registry every emitted EDE code must be registered in),
// defined here so the mapping stays beside ErrorToEDE.
const EDEZJDNSValidationLimit = ede.ValidationLimit

// Common DNSSEC-related errors.
var (
	ErrNoRRSIG              = errors.New("no RRSIG found for rrset")
	ErrMissingRRSIG         = errors.New("answer RRset has no RRSIG")
	ErrNoDNSKEY             = errors.New("no DNSKEY found for zone")
	ErrNoDS                 = errors.New("no DS found for delegation")
	ErrDSMismatch           = errors.New("DS digest does not match DNSKEY")
	ErrBogusSignature       = errors.New("bogus DNSSEC signature")
	ErrSignatureExpired     = errors.New("RRSIG signature has expired")
	ErrSignatureNotYet      = errors.New("RRSIG signature is not yet valid")
	ErrUnsupportedAlgorithm = errors.New("unsupported DNSKEY algorithm")
	ErrUnsupportedDigest    = errors.New("unsupported DS digest type")
	ErrNoZoneKeyBit         = errors.New("DNSKEY lacks the Zone Key flag")
	ErrMissingNSEC          = errors.New("no valid NSEC/NSEC3 denial-of-existence proof")
	ErrInsecureDelegation   = errors.New("insecure delegation")
	ErrSignerOutOfBailiwick = errors.New("RRSIG signer name out of bailiwick")
	ErrWildcardUnproven     = errors.New("wildcard expansion lacks closest-encloser proof")
	ErrLimitExceeded        = errors.New("validation work limit exceeded")
	ErrValidationDeadline   = errors.New("DNSSEC validation deadline exceeded")
	// ErrLookupUnavailable wraps a validation sub-query's transport failure
	// (connection refused, unreachable network): no evidence was obtained,
	// so nothing can be said about the data — it maps to the private-use
	// validation-limit EDE alongside the deadline, never to Bogus.
	ErrLookupUnavailable          = errors.New("validation lookup unavailable")
	ErrUnsupportedNSEC3Iterations = errors.New("NSEC3 iteration count above the validator cap (RFC 9276 §3.2)")
	ErrNoTrustAnchor              = errors.New("no DNSSEC trust anchor configured")
	// ErrTrustPointDeleted is the RFC 5011 §5 deleted-trust-point state:
	// the managed store was seeded and holds no trusted anchor.  An insecure
	// verdict, not a data verdict.
	ErrTrustPointDeleted = errors.New("trust point deleted (RFC 5011 §5)")
)

// ErrorToEDE maps a DNSSEC validation error to its RFC 8914 Extended DNS Error
// info code.
func ErrorToEDE(err error) uint16 {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, ErrSignatureExpired):
		return dns.ExtendedErrorSignatureExpired
	case errors.Is(err, ErrSignatureNotYet):
		return dns.ExtendedErrorSignatureNotYetValid
	case errors.Is(err, ErrUnsupportedAlgorithm):
		return dns.ExtendedErrorUnsupportedDNSKEYAlgorithm
	case errors.Is(err, ErrUnsupportedDigest):
		return dns.ExtendedErrorUnsupportedDSDigestType
	case errors.Is(err, ErrNoZoneKeyBit):
		return dns.ExtendedErrorNoZoneKeyBitSet
	case errors.Is(err, ErrMissingNSEC), errors.Is(err, ErrWildcardUnproven):
		return dns.ExtendedErrorNSECMissing
	case errors.Is(err, ErrMissingRRSIG), errors.Is(err, ErrNoRRSIG):
		return dns.ExtendedErrorRRSIGsMissing
	case errors.Is(err, ErrNoDNSKEY), errors.Is(err, ErrNoTrustAnchor), errors.Is(err, ErrDSMismatch):
		// ErrDSMismatch is RFC 8914 §4.9's exact shape at both its wrap
		// sites: "no DNSKEY matches the DS records" (crypto.go) and "root
		// DNSKEY set does not match trust anchor" (chain_trust.go — the
		// §4.9 "or the trust anchor" variant) — the chain never links, no
		// cryptography ran.  Live cross-check: 1.1.1.1 answers EDE 9 for
		// the same deliberately mismatched DS (dnssec-failed.org) we used
		// to report as the catch-all EDE 6.
		return dns.ExtendedErrorDNSKEYMissing
	case errors.Is(err, ErrUnsupportedNSEC3Iterations):
		return dns.ExtendedErrorUnsupportedNSEC3IterValue
	case errors.Is(err, ErrLimitExceeded), errors.Is(err, ErrValidationDeadline), errors.Is(err, ErrLookupUnavailable):
		// A validator resource limit — the work budget, the wall-clock
		// deadline, or an unreachable upstream for a sub-query — says
		// nothing about the data.  RFC 8914 has no assigned code for it and
		// DNSSEC Bogus (6) would misreport a verdict the validator never
		// reached, so the ZJDNS private-use range carries it
		// (EDEZJDNSValidationLimit, RFC 8914 §5.2).
		return EDEZJDNSValidationLimit
	default:
		return dns.ExtendedErrorDNSBogus
	}
}

// ValidationEDE reports whether an EDE info-code is a DNSSEC validation
// verdict — a code ErrorToEDE produces that condemns the data.  The
// validation-limit code is excluded: it says the validator gave up, not
// that the data is bad.  Resolution failures carry their EDE in the same
// QueryResult field (a lame delegation's No Reachable Authority, an
// upstream's own code on a failed query), so "an EDE is set" is not
// "validation failed" — the stats journal classifies bogus by this
// predicate.
func ValidationEDE(code uint16) bool {
	switch code {
	case
		dns.ExtendedErrorUnsupportedDNSKEYAlgorithm,
		dns.ExtendedErrorUnsupportedDSDigestType,
		dns.ExtendedErrorDNSBogus,
		dns.ExtendedErrorSignatureExpired,
		dns.ExtendedErrorSignatureNotYetValid,
		dns.ExtendedErrorDNSKEYMissing,
		dns.ExtendedErrorRRSIGsMissing,
		dns.ExtendedErrorNoZoneKeyBitSet,
		dns.ExtendedErrorNSECMissing,
		dns.ExtendedErrorUnsupportedNSEC3IterValue:
		return true
	}
	return false
}

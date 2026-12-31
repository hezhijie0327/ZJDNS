package dnssec

import (
	"errors"
	"fmt"
	"testing"

	"codeberg.org/miekg/dns"
)

// TestValidationEDE pins the set of EDE codes that are DNSSEC validation
// verdicts: everything ErrorToEDE produces except the validation-limit code,
// which says the validator gave up, not that the data is bad.  A new mapping
// in ErrorToEDE must be added here too, or its failures stop reading as
// bogus downstream.
func TestValidationEDE(t *testing.T) {
	for _, tc := range []struct {
		err     error
		code    uint16
		verdict bool
	}{
		{ErrSignatureExpired, dns.ExtendedErrorSignatureExpired, true},
		{ErrSignatureNotYet, dns.ExtendedErrorSignatureNotYetValid, true},
		{ErrUnsupportedAlgorithm, dns.ExtendedErrorUnsupportedDNSKEYAlgorithm, true},
		{ErrUnsupportedDigest, dns.ExtendedErrorUnsupportedDSDigestType, true},
		{ErrNoZoneKeyBit, dns.ExtendedErrorNoZoneKeyBitSet, true},
		{ErrMissingNSEC, dns.ExtendedErrorNSECMissing, true},
		{ErrWildcardUnproven, dns.ExtendedErrorNSECMissing, true},
		{ErrMissingRRSIG, dns.ExtendedErrorRRSIGsMissing, true},
		{ErrNoRRSIG, dns.ExtendedErrorRRSIGsMissing, true},
		{ErrNoDNSKEY, dns.ExtendedErrorDNSKEYMissing, true},
		{ErrDSMismatch, dns.ExtendedErrorDNSKEYMissing, true},
		{ErrNoTrustAnchor, dns.ExtendedErrorDNSKEYMissing, true},
		{ErrUnsupportedNSEC3Iterations, dns.ExtendedErrorUnsupportedNSEC3IterValue, true},
		{ErrBogusSignature, dns.ExtendedErrorDNSBogus, true},
		{ErrLimitExceeded, EDEZJDNSValidationLimit, false},
		{ErrValidationDeadline, EDEZJDNSValidationLimit, false},
	} {
		if got := ErrorToEDE(tc.err); got != tc.code {
			t.Errorf("ErrorToEDE(%v) = %d, want %d", tc.err, got, tc.code)
		}
		if ValidationEDE(tc.code) != tc.verdict {
			t.Errorf("ValidationEDE(%d) for %v = %v, want %v", tc.code, tc.err, !tc.verdict, tc.verdict)
		}
	}
	// Codes that describe a resolution failure, not the data's DNSSEC state.
	for _, code := range []uint16{
		0, dns.ExtendedErrorOther, dns.ExtendedErrorStaleAnswer, dns.ExtendedErrorForgedAnswer,
		dns.ExtendedErrorCachedError, dns.ExtendedErrorNotReady, dns.ExtendedErrorBlocked,
		dns.ExtendedErrorCensored, dns.ExtendedErrorFiltered, dns.ExtendedErrorProhibited,
		dns.ExtendedErrorStaleNXDOMAINAnswer, dns.ExtendedErrorNotAuthoritative,
		dns.ExtendedErrorNotSupported, dns.ExtendedErrorNoReachableAuthority,
		dns.ExtendedErrorNetworkError, dns.ExtendedErrorInvalidData,
	} {
		if ValidationEDE(code) {
			t.Errorf("ValidationEDE(%d) = true, want false", code)
		}
	}
}

// A validation sub-query that cannot reach its upstream at all (connection
// refused on a TCP fallback, no route) obtains no evidence — it must map to
// the private-use validation-limit EDE, never to Bogus: "bogus" is a
// cryptographic verdict about data the validator never saw.  Live-shaped
// red: a two-instance cascade (A validating over a UDP-only B) surfaced
// "lookup . DNSKEY failed: tcp fallback ... connection refused" as EDE 6.
func TestErrorToEDELookupUnavailable(t *testing.T) {
	err := fmt.Errorf("lookup . DNSKEY failed: %w",
		errors.Join(ErrLookupUnavailable, errors.New("tcp fallback after truncated response failed: dial tcp 127.0.0.1:10535: connect: connection refused")))
	if code := ErrorToEDE(err); code != EDEZJDNSValidationLimit {
		t.Fatalf("unreachable lookup EDE = %d, want %d (private-use limit, never Bogus 6)", code, EDEZJDNSValidationLimit)
	}
}

package dnssec

import (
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

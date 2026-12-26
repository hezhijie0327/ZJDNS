// ML-DSA-44 downgrade protection (draft-westerbaan-dnssec-mldsa §8.2): a
// multisigned zone advertises its algorithms through the authenticated DS
// RRset.  When the DS advertises ML-DSA-44, a lenient any-valid-path
// validator (RFC 6840 §5.11) can be fed forged classical-only answers once
// the attacker strips the ML-DSA-44 signatures — the DS promised crypto the
// answer no longer carries.  The draft's mitigation: insist on a valid
// ML-DSA-44 RRSIG whenever the zone's DS advertises it.

package dnssec

import (
	"errors"
	"fmt"

	"codeberg.org/miekg/dns"
)

// ErrMLDSADowngrade marks an answer that validated through a weaker
// algorithm while the signer's authenticated DS advertised ML-DSA-44 and no
// valid ML-DSA-44 RRSIG was present — the draft §8.2 downgrade shape.
var ErrMLDSADowngrade = errors.New("ml-dsa-44 downgrade: the DS advertises algorithm 18 but no valid algorithm-18 RRSIG authenticated the data")

// dsHasMLDSA44 reports whether the DS set advertises the ML-DSA-44
// algorithm (18) — the zone's authenticated PQ availability signal.
func DSHasMLDSA44(ds []*dns.DS) bool {
	for _, d := range ds {
		if d != nil && d.Algorithm == dns.MLDSA44 {
			return true
		}
	}
	return false
}

// CheckMLDSADowngrade enforces the draft §8.2 mitigation for one validated
// response: when the authenticated childDS advertises ML-DSA-44, at least
// one of the response's verified RRSIGs must be an ML-DSA-44 signature.
// RRSIGs carried in answer/extra but absent from verifiedSigs failed
// validation (or belong to skipped RRsets) — neither counts toward the
// advertisement.  Returns nil when the guard does not apply.
func CheckMLDSADowngrade(childDS []*dns.DS, verifiedSigs []*dns.RRSIG) error {
	if !DSHasMLDSA44(childDS) {
		return nil
	}
	for _, s := range verifiedSigs {
		if s != nil && s.Algorithm == dns.MLDSA44 {
			return nil
		}
	}
	return fmt.Errorf("%w", ErrMLDSADowngrade)
}

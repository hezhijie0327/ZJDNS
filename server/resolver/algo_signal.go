// The RFC 6975 algorithm-understanding signal an outbound query carries.

package resolver

import (
	"zjdns/edns"
	"zjdns/server/resolver/dnssec"
)

// algorithmSignal is the RFC 6975 signal an outbound query carries: a
// resolution validated here unions the validator's own lists with the
// client's (§4.2.1 MUST — an authority that suppresses signatures for
// algorithms absent from the list would otherwise strip exactly the ones
// this resolver verifies); a non-validating one relays the client's verbatim
// (§4.2.2 MUST).  nil when the client set none: the options are never added
// unprompted (§4.2.1 leaves that a MAY, and authorities were observed
// dropping queries that carry them).
func algorithmSignal(validating bool, algo *edns.AlgoSignal) *edns.AlgoSignal {
	if validating {
		return edns.UnionAlgoSignal(algo, &dnssec.SupportedAlgorithms)
	}
	return algo
}

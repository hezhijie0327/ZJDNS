package dnssec

import (
	"slices"
	"testing"

	"codeberg.org/miekg/dns"
)

// TestSupportedAlgorithms pins the RFC 6975 lists to the predicates that
// decide what the validator accepts: every algorithm number is listed
// exactly when its predicate holds, and the concrete sets are spelled out so
// a change to either side shows up as a diff.
func TestSupportedAlgorithms(t *testing.T) {
	for alg := range 256 {
		number := uint8(alg)
		if got := slices.Contains(SupportedAlgorithms.DAU, number); got != isVerifiedAlgorithm(number) {
			t.Errorf("DAU lists algorithm %d = %t, the verifier accepts it = %t", number, got, isVerifiedAlgorithm(number))
		}
		if got := slices.Contains(SupportedAlgorithms.DHU, number); got != isSupportedDSDigest(number) {
			t.Errorf("DHU lists digest %d = %t, the validator accepts it = %t", number, got, isSupportedDSDigest(number))
		}
		if got := slices.Contains(SupportedAlgorithms.N3U, number); got != isSupportedNSEC3Hash(number) {
			t.Errorf("N3U lists hash %d = %t, the validator accepts it = %t", number, got, isSupportedNSEC3Hash(number))
		}
	}

	want := struct{ dau, dhu, n3u []byte }{
		// RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512, ECDSAP256SHA256,
		// ECDSAP384SHA384, ED25519, ED448, SM2SM3, ML-DSA-44, ECC-GOST12.
		dau: []byte{5, 7, 8, 10, 13, 14, 15, 16, 17, 18, 23},
		// SHA-1, SHA-256, GOST R 34.11-2012, SHA-384, SM3.
		dhu: []byte{1, 2, 4, 5, 6},
		n3u: []byte{dns.SHA1},
	}
	if !bytesEqual(SupportedAlgorithms.DAU, want.dau) || !bytesEqual(SupportedAlgorithms.DHU, want.dhu) || !bytesEqual(SupportedAlgorithms.N3U, want.n3u) {
		t.Errorf("supported algorithms = %v / %v / %v, want %v / %v / %v",
			SupportedAlgorithms.DAU, SupportedAlgorithms.DHU, SupportedAlgorithms.N3U, want.dau, want.dhu, want.n3u)
	}
}

func bytesEqual(a, b []byte) bool {
	return slices.Equal(a, b)
}

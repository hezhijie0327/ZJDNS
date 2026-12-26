package dnssec

// ML-DSA-44 downgrade guard tests (draft-westerbaan-dnssec-mldsa §8.2).

import (
	"errors"
	"testing"

	"codeberg.org/miekg/dns"
)

func ds(keyTag uint16, alg uint8) *dns.DS {
	return &dns.DS{KeyTag: keyTag, Algorithm: alg, DigestType: dns.SHA384}
}

func sig(alg uint8) *dns.RRSIG {
	return &dns.RRSIG{Algorithm: alg}
}

// TestCheckMLDSADowngrade pins the §8.2 semantics: the guard fires only
// when the authenticated DS advertises ML-DSA-44 AND no verified signature
// is an ML-DSA-44 one — the broken-or-stripped PQ path with a weaker
// algorithm carrying the data.
func TestCheckMLDSADowngrade(t *testing.T) {
	dsPQ13 := []*dns.DS{ds(47303, 18), ds(29402, 13)}
	dsClassical := []*dns.DS{ds(29402, 13)}

	if err := CheckMLDSADowngrade(dsClassical, []*dns.RRSIG{sig(13)}); err != nil {
		t.Fatalf("classical-only DS with classical sig: %v", err)
	}
	if err := CheckMLDSADowngrade(dsPQ13, []*dns.RRSIG{sig(18)}); err != nil {
		t.Fatalf("DS advertises 18 and the 18 sig verified: %v", err)
	}
	if err := CheckMLDSADowngrade(dsPQ13, []*dns.RRSIG{sig(13), sig(18)}); err != nil {
		t.Fatalf("DS advertises 18 and both verified: %v", err)
	}
	var nilSigs []*dns.RRSIG
	if err := CheckMLDSADowngrade(nil, nilSigs); err != nil {
		t.Fatalf("no DS, no sigs: %v", err)
	}
	if err := CheckMLDSADowngrade(dsPQ13, nilSigs); !errors.Is(err, ErrMLDSADowngrade) {
		t.Fatalf("DS advertises 18 with no sigs (stripped): %v, want ErrMLDSADowngrade", err)
	}
	if err := CheckMLDSADowngrade(dsPQ13, []*dns.RRSIG{sig(13)}); !errors.Is(err, ErrMLDSADowngrade) {
		t.Fatalf("DS advertises 18 but only 13 verified (downgrade): %v, want ErrMLDSADowngrade", err)
	}
}

// TestDSHasMLDSA44 pins the advertisement predicate.
func TestDSHasMLDSA44(t *testing.T) {
	if DSHasMLDSA44([]*dns.DS{ds(1, 13), ds(2, 8)}) {
		t.Fatal("classical-only DS must not advertise ML-DSA-44")
	}
	if !DSHasMLDSA44([]*dns.DS{ds(1, 8), ds(2, 18)}) {
		t.Fatal("DS with algorithm 18 must advertise ML-DSA-44")
	}
	if DSHasMLDSA44(nil) {
		t.Fatal("nil DS must not advertise")
	}
}

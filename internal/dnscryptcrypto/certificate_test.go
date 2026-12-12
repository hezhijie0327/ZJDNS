package dnscryptcrypto

import (
	"errors"
	"testing"
)

// TestUnmarshalBinaryPQAllOrNothing pins the UnmarshalBinary contract: a PQ
// cert whose client magic fails the QUIC-collision check is rejected with
// the receiver untouched.  The classical path validates before the first
// field write; a PQ path that writes Signature/PqPublicKey/ClientMagic
// before the same check leaves a rejected cert half-populated — exactly
// the "caller might mistake for valid" state the contract forbids.
func TestUnmarshalBinaryPQAllOrNothing(t *testing.T) {
	pk := make([]byte, PQPublicKeySize)
	valid := &Certificate{
		ESVersion:   XWingPQ,
		PqPublicKey: append([]byte(nil), pk...),
		Serial:      7, NotBefore: 100, NotAfter: 200,
	}
	valid.ClientMagic = PQCertClientMagic(pk)
	pristine, err := valid.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	blob := append([]byte(nil), pristine...)
	for i := 0; i < 7; i++ {
		blob[CertPQMagicOff+i] = 0 // seven zero bytes collide with QUIC
	}

	var c Certificate
	if err := c.UnmarshalBinary(blob); !errors.Is(err, ErrClientMagicQUIC) {
		t.Fatalf("corrupted PQ cert = %v, want ErrClientMagicQUIC", err)
	}
	if c.ESVersion != 0 || len(c.PqPublicKey) != 0 || c.Serial != 0 {
		t.Fatalf("rejected PQ cert left the receiver populated: esVersion=%v pkLen=%d serial=%d", c.ESVersion, len(c.PqPublicKey), c.Serial)
	}

	var ok Certificate
	if err := ok.UnmarshalBinary(pristine); err != nil {
		t.Fatalf("pristine PQ cert rejected: %v", err)
	}
	if ok.Serial != 7 || ok.NotAfter != 200 {
		t.Fatalf("pristine round trip = serial %d notAfter %d, want 7/200", ok.Serial, ok.NotAfter)
	}
}

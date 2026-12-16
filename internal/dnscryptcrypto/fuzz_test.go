package dnscryptcrypto

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzCertificateUnmarshal feeds arbitrary bytes to the certificate parser
// and pins two contracts: a blob rejected for its client magic leaves the
// receiver untouched (all-or-nothing), and an accepted blob re-marshals to
// the very same bytes.
func FuzzCertificateUnmarshal(f *testing.F) {
	pq := make([]byte, PQPublicKeySize)
	validPQ := &Certificate{ESVersion: XWingPQ, PqPublicKey: append([]byte(nil), pq...), Serial: 7, NotBefore: 100, NotAfter: 200}
	validPQ.ClientMagic = PQCertClientMagic(pq)
	pqBlob, err := validPQ.MarshalBinary()
	if err != nil {
		f.Fatalf("marshal PQ seed: %v", err)
	}

	var pk [KeySize]byte
	for i := range pk {
		pk[i] = 0x42
	}
	classical := &Certificate{ESVersion: XChacha20Poly1305, ResolverPk: pk, Serial: 7, NotBefore: 100, NotAfter: 200}
	copy(classical.ClientMagic[:], pk[:ClientMagicSize])
	classicalBlob, err := classical.MarshalBinary()
	if err != nil {
		f.Fatalf("marshal classical seed: %v", err)
	}

	f.Add(pqBlob)
	f.Add(classicalBlob)
	f.Add(pqBlob[:len(pqBlob)/2])
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, b []byte) {
		var c Certificate
		err := c.UnmarshalBinary(b)
		if errors.Is(err, ErrClientMagicQUIC) || errors.Is(err, ErrClientMagicReserved) {
			if c.ESVersion != 0 || len(c.PqPublicKey) != 0 || c.Serial != 0 || c.ResolverPk != ([KeySize]byte{}) {
				t.Fatalf("cert rejected for its client magic left the receiver populated: esVersion=%v pkLen=%d serial=%d", c.ESVersion, len(c.PqPublicKey), c.Serial)
			}
		}
		if err != nil {
			return
		}
		again, err := c.MarshalBinary()
		if err != nil {
			t.Fatalf("a certificate the parser accepted does not marshal: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("round trip changed the certificate: %d bytes in, %d out", len(b), len(again))
		}
	})
}

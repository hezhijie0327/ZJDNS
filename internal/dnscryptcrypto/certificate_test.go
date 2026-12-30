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
	for i := range 7 {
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

// TestUnmarshalBinaryReservedMagic pins the draft's second reservation: a
// classical certificate whose client magic equals <resume-magic> ("PQResume")
// or the anonymized-relay magic is refused — accepted, every query to that
// resolver would be dispatched to the PQ-resumption / relay branch instead
// of the classical decrypt path.
func TestUnmarshalBinaryReservedMagic(t *testing.T) {
	var relay [ClientMagicSize]byte
	copy(relay[:], AnonymizedMagic[:ClientMagicSize])
	for name, magic := range map[string][ClientMagicSize]byte{"resume": PQResumeMagic, "relay": relay} {
		c := &Certificate{ESVersion: XChacha20Poly1305, Serial: 1, NotBefore: 10, NotAfter: 20}
		copy(c.ResolverPk[:], make([]byte, KeySize))
		c.ClientMagic = magic
		blob, err := c.MarshalBinary()
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		var got Certificate
		if err := got.UnmarshalBinary(blob); !errors.Is(err, ErrClientMagicReserved) {
			t.Errorf("%s magic: err = %v, want ErrClientMagicReserved", name, err)
		}
	}
	ordinary := [ClientMagicSize]byte{0x01}
	if err := ValidateClientMagic(ordinary); err != nil {
		t.Errorf("ordinary magic rejected: %v", err)
	}
}

// TestUnmarshalBinaryMinorVersion: <protocol-minor-version> is 0x00 0x00 in
// the only defined revision (draft-denis-dprive-dnscrypt §10.2).  The field
// precedes the signature, so a nonzero value is unsigned — accepted, it was
// silently rewritten to zero on re-serialization.
func TestUnmarshalBinaryMinorVersion(t *testing.T) {
	pq := make([]byte, PQPublicKeySize)
	pqCert := &Certificate{ESVersion: XWingPQ, PqPublicKey: append([]byte(nil), pq...), Serial: 7, NotBefore: 100, NotAfter: 200}
	pqCert.ClientMagic = PQCertClientMagic(pq)
	classical := &Certificate{ESVersion: XChacha20Poly1305, Serial: 7, NotBefore: 100, NotAfter: 200}
	copy(classical.ClientMagic[:], make([]byte, ClientMagicSize))
	classical.ClientMagic[0] = 0x01

	for name, cert := range map[string]*Certificate{"classical": classical, "pq": pqCert} {
		blob, err := cert.MarshalBinary()
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		for _, minor := range [][2]byte{{0x00, 0x01}, {0x01, 0x00}, {'0', '0'}} {
			tampered := append([]byte(nil), blob...)
			copy(tampered[CertMinorOff:CertMinorOff+2], minor[:])
			var got Certificate
			if err := got.UnmarshalBinary(tampered); !errors.Is(err, ErrCertMinorVersion) {
				t.Errorf("%s cert with minor version %x: err = %v, want ErrCertMinorVersion", name, minor, err)
			}
			if got.ESVersion != 0 || got.Serial != 0 || len(got.PqPublicKey) != 0 {
				t.Errorf("%s cert with minor version %x left the receiver populated", name, minor)
			}
		}
	}
}

// TestUnmarshalBinaryClassicalExactLength pins the exact-shape rule (RFC
// draft-denis-dprive-dnscrypt §10.2): a CLASSICAL certificate is exactly
// CertByteLength (124) bytes — the 1320-byte length is defined only for PQ
// certs, so a 1320-byte classical-shaped buffer is a malformed PQ cert, not
// a padded classical one.  The classical branch previously read the first
// 124 bytes and silently ignored the trailing 1196, so the accepted parse
// re-marshalled to a different length (the consumer-visible round-trip
// contract; found by FuzzCertificateUnmarshal).
func TestUnmarshalBinaryClassicalExactLength(t *testing.T) {
	var pk [KeySize]byte
	classical := &Certificate{ESVersion: XChacha20Poly1305, ResolverPk: pk, Serial: 7, NotBefore: 100, NotAfter: 200}
	copy(classical.ClientMagic[:], pk[:ClientMagicSize])
	blob, err := classical.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(blob) != CertByteLength {
		t.Fatalf("setup: classical cert = %d bytes", len(blob))
	}

	padded := append([]byte(nil), blob...)
	padded = append(padded, make([]byte, PQCertByteLength-CertByteLength)...)
	var c Certificate
	if err := c.UnmarshalBinary(padded); !errors.Is(err, ErrCertTooShort) {
		t.Fatalf("1320-byte classical-shaped cert = %v, want ErrCertTooShort", err)
	}
}

// TestUnmarshalBinaryResetsStalePQFields pins the all-or-nothing contract
// ACROSS parses: reusing a receiver that parsed a PQ certificate and then
// handing it a classical blob must not leave the stale PQ key and context
// populated while ESVersion says classical — the doc contract is per-parse,
// and the classical branch never cleared the PQ fields.
func TestUnmarshalBinaryResetsStalePQFields(t *testing.T) {
	pq := make([]byte, PQPublicKeySize)
	pqCert := &Certificate{ESVersion: XWingPQ, PqPublicKey: append([]byte(nil), pq...), Serial: 7, NotBefore: 100, NotAfter: 200}
	pqCert.ClientMagic = PQCertClientMagic(pq)
	pqBlob, err := pqCert.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal pq: %v", err)
	}

	var pk [KeySize]byte
	classical := &Certificate{ESVersion: XChacha20Poly1305, ResolverPk: pk, Serial: 7, NotBefore: 100, NotAfter: 200}
	copy(classical.ClientMagic[:], pk[:ClientMagicSize])
	classical.ClientMagic[0] = 0x01 // an all-zero magic collides with QUIC — the reserved-magic guard
	classicalBlob, err := classical.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal classical: %v", err)
	}

	var c Certificate
	if err := c.UnmarshalBinary(pqBlob); err != nil {
		t.Fatalf("pq parse: %v", err)
	}
	if err := c.UnmarshalBinary(classicalBlob); err != nil {
		t.Fatalf("classical parse: %v", err)
	}
	if len(c.PqPublicKey) != 0 || len(c.PqCertContext) != 0 {
		t.Fatalf("classical parse after a PQ parse kept stale PQ fields (pk=%d ctx=%d bytes)", len(c.PqPublicKey), len(c.PqCertContext))
	}
}

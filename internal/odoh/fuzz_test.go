package odoh

import (
	"bytes"
	"testing"
)

// fuzzQueryWire is a minimal DNS query: header + question example.com. A IN.
func fuzzQueryWire() []byte {
	return []byte{
		0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
}

// FuzzParseMessage feeds arbitrary bytes to the sealed-message parser: an
// accepted message re-marshals byte-identically, and opening any message —
// wrong key, garbage ciphertext — is an error, never a panic.
func FuzzParseMessage(f *testing.F) {
	kp, err := NewKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	sealed, _, err := SealQuery(fuzzQueryWire(), kp.Config())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sealed.Marshal())
	f.Add([]byte{})
	f.Add([]byte{0x01})

	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseMessage(b)
		if err != nil {
			return
		}
		if again := m.Marshal(); !bytes.Equal(again, b) {
			t.Fatalf("round trip changed the sealed message: %d bytes in, %d out", len(b), len(again))
		}
		_, _, _ = OpenQuery(m, NewKeyRing(kp))
	})
}

// FuzzParsePlaintext pins the plaintext parser's round trip.
func FuzzParsePlaintext(f *testing.F) {
	f.Add((&Plaintext{DNSMessage: fuzzQueryWire()}).Marshal())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePlaintext(b)
		if err != nil {
			return
		}
		if again := p.Marshal(); !bytes.Equal(again, b) {
			t.Fatalf("round trip changed the plaintext: %d bytes in, %d out", len(b), len(again))
		}
	})
}

// FuzzParseConfigs pins the ObliviousDoHConfigs parser: an accepted blob
// re-marshals byte-identically.
func FuzzParseConfigs(f *testing.F) {
	kp, err := NewKeyPair()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(kp.Configs())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		configs, err := ParseConfigs(b)
		if err != nil {
			return
		}
		if again := MarshalConfigs(configs); !bytes.Equal(again, b) {
			t.Fatalf("round trip changed the configs: %d bytes in, %d out", len(b), len(again))
		}
	})
}

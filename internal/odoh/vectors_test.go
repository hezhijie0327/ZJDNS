package odoh

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

// Cross-implementation vectors shared by cloudflare/odoh-go (the library
// routedns runs) and cloudflare/odoh-rs (the library odoh-client-rs and
// modoh-server run): both repositories ship a byte-identical
// test-vectors.json, vendored under testdata/ with their license notices.
// Each transaction pins the whole target-side flow against the other
// implementations — seed → key pair → decrypt the sealed query → derive the
// response keying material → re-encrypt the answer byte for byte under the
// vector's fixed nonce.  odoh-rs uses the same file to detect a wrong HPKE
// version ("assert with fixed response nonce to make sure the right hpke
// version is being used"), so this also pins the exporter behaviour both
// ecosystems share.
type odohVector struct {
	KEMID         uint16            `json:"kem_id"`
	KDFID         uint16            `json:"kdf_id"`
	AEADID        uint16            `json:"aead_id"`
	ODOHConfigs   string            `json:"odohconfigs"`
	PublicKeySeed string            `json:"public_key_seed"`
	KeyID         string            `json:"key_id"`
	Transactions  []odohTransaction `json:"transactions"`
}

type odohTransaction struct {
	Query                 string `json:"query"`
	QueryPaddingLength    int    `json:"queryPaddingLength"`
	Response              string `json:"response"`
	ResponsePaddingLength int    `json:"responsePaddingLength"`
	ObliviousQuery        string `json:"obliviousQuery"`
	ObliviousResponse     string `json:"obliviousResponse"`
}

func TestCrossImplementationVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/test-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []odohVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}

	for vi, v := range vectors {
		kp, err := NewKeyPairFromSeed(v.KEMID, v.KDFID, v.AEADID, mustHex(t, v.PublicKeySeed))
		if err != nil {
			t.Fatalf("vector %d: NewKeyPairFromSeed: %v", vi, err)
		}
		// The seed derivation, published configs, and key_id must match the
		// other implementations byte for byte.
		if !bytes.Equal(kp.KeyID(), mustHex(t, v.KeyID)) {
			t.Fatalf("vector %d: key_id = %x, want %s", vi, kp.KeyID(), v.KeyID)
		}
		if !bytes.Equal(kp.Configs(), mustHex(t, v.ODOHConfigs)) {
			t.Fatalf("vector %d: configs = %x, want %s", vi, kp.Configs(), v.ODOHConfigs)
		}
		ring := NewKeyRing(kp)

		for ti, tx := range v.Transactions {
			qmsg, err := ParseMessage(mustHex(t, tx.ObliviousQuery))
			if err != nil {
				t.Fatalf("vector %d tx %d: parse query: %v", vi, ti, err)
			}
			plain, rc, err := OpenQuery(qmsg, ring)
			if err != nil {
				t.Fatalf("vector %d tx %d: OpenQuery: %v", vi, ti, err)
			}
			if !bytes.Equal(plain.DNSMessage, mustHex(t, tx.Query)) || len(plain.Padding) != tx.QueryPaddingLength {
				t.Fatalf("vector %d tx %d: decrypted query mismatch (padding %d, want %d)", vi, ti, len(plain.Padding), tx.QueryPaddingLength)
			}

			want := mustHex(t, tx.ObliviousResponse)
			template, err := ParseMessage(want)
			if err != nil {
				t.Fatalf("vector %d tx %d: parse response: %v", vi, ti, err)
			}
			sealed, err := rc.sealResponse(mustHex(t, tx.Response), make([]byte, tx.ResponsePaddingLength), template.KeyID)
			if err != nil {
				t.Fatalf("vector %d tx %d: sealResponse: %v", vi, ti, err)
			}
			if !bytes.Equal(sealed.Marshal(), want) {
				t.Fatalf("vector %d tx %d: sealed response = %x, want %x", vi, ti, sealed.Marshal(), want)
			}
		}
	}
}

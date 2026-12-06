// Package odoh implements the Oblivious DNS over HTTPS wire format and
// HPKE-based query/response encryption (RFC 9230).  The protocol has three
// roles — Client, Proxy (relay), and Target — where the Client encrypts a DNS
// query under a Target public key so a relay can forward it without seeing
// the plaintext, and only the Target can decrypt it.
package odoh

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"
)

// Protocol constants (RFC 9230).
const (
	// Message types (RFC 9230 §6.1).
	MessageTypeQuery    uint8 = 0x01
	MessageTypeResponse uint8 = 0x02

	// ConfigVersion is the only defined ObliviousDoHConfig version.
	ConfigVersion uint16 = 0x0001

	// Default suite identifiers — the RFC 9230 §9 mandatory cipher suite.
	DefaultKEMID  uint16 = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	DefaultKDFID  uint16 = 0x0001 // HKDF-SHA256
	DefaultAEADID uint16 = 0x0001 // AES-128-GCM

	// keySeedSize is the private-key scalar length for the default X25519 KEM.
	keySeedSize = 32
)

// HPKE info strings and derivation labels (RFC 9230 §6.2).
const (
	infoQuery    = "odoh query"
	infoResponse = "odoh response"
	labelKeyID   = "odoh key id"
	labelKey     = "odoh key"
	labelNonce   = "odoh nonce"
)

// suiteSize is the KDF output length Nh for HKDF-SHA256 — the only suite KDF
// used for the key_id and response derivations by the default configuration.
const suiteSize = 32

// ErrUnknownKeyID reports a query carrying a key_id no loaded target key
// matches (RFC 9230 §8: the Target answers 401 Unauthorized).
var ErrUnknownKeyID = errors.New("unknown key id")

// suite returns the HPKE cipher suite for the given identifiers plus the KEM
// scheme for key handling.  Unsupported identifiers are rejected — clients
// MUST ignore configs with unknown suites (RFC 9230 §5).
func suite(kemID, kdfID, aeadID uint16) (hpke.Suite, kem.Scheme, error) {
	k := hpke.KEM(kemID)
	kd := hpke.KDF(kdfID)
	a := hpke.AEAD(aeadID)
	if !k.IsValid() || !kd.IsValid() || !a.IsValid() {
		return hpke.Suite{}, nil, fmt.Errorf("unsupported HPKE suite (kem=%#x kdf=%#x aead=%#x)", kemID, kdfID, aeadID)
	}
	return hpke.NewSuite(k, kd, a), k.Scheme(), nil
}

// responseNonceLen is the RFC 9230 §8 response nonce length:
// random(max(Nn, Nk)) bytes, carried in the response KeyID field.
func responseNonceLen(aeadID uint16) int {
	a := hpke.AEAD(aeadID)
	if !a.IsValid() {
		return 0
	}
	return max(int(a.KeySize()), int(a.NonceSize()))
}

// deriveSecrets implements RFC 9230 §6.2 derive_secrets: both sides derive
// the answer AEAD key and nonce from the query HPKE exporter, the query
// plaintext, and the fresh response nonce.
func deriveSecrets(kdfID, aeadID uint16, exporterSecret, queryPlaintext, respNonce []byte) (key, nonce []byte, err error) {
	kdf := hpke.KDF(kdfID)
	if !kdf.IsValid() || len(exporterSecret) == 0 {
		return nil, nil, errors.New("invalid response derivation input")
	}
	salt := make([]byte, 0, len(queryPlaintext)+2+len(respNonce))
	salt = append(salt, queryPlaintext...)
	salt = append(salt, byte(uint16(len(respNonce))>>8), byte(len(respNonce))) //nolint:gosec // G115: respNonce is max(Nn, Nk) ≤ 32 bytes
	salt = append(salt, respNonce...)
	prk := kdf.Extract(exporterSecret, salt)
	a := hpke.AEAD(aeadID)
	key = kdf.Expand(prk, []byte(labelKey), a.KeySize())
	nonce = kdf.Expand(prk, []byte(labelNonce), a.NonceSize())
	return key, nonce, nil
}

// openAEAD instantiates the AEAD for the manual answer seal/open (the HPKE
// sequence context is not used for answers — RFC 9230 derives a standalone
// AEAD key/nonce per response).
func openAEAD(aeadID uint16, key []byte) (cipher.AEAD, error) {
	a := hpke.AEAD(aeadID)
	if !a.IsValid() {
		return nil, errors.New("unsupported AEAD")
	}
	return a.New(key)
}

// queryAAD is the RFC 9230 §6.2 associated data for query encryption:
// 0x01 || len(key_id) || key_id.
func queryAAD(keyID []byte) []byte {
	aad := make([]byte, 0, 3+len(keyID))
	aad = append(aad, MessageTypeQuery, byte(uint16(len(keyID))>>8), byte(len(keyID))) //nolint:gosec // G115: key_id is a uint16-bounded wire field (Nh = 32)
	return append(aad, keyID...)
}

// responseAAD is the RFC 9230 §6.2 associated data for answer encryption:
// 0x02 || len(resp_nonce) || resp_nonce.
func responseAAD(respNonce []byte) []byte {
	aad := make([]byte, 0, 3+len(respNonce))
	aad = append(aad, MessageTypeResponse, byte(uint16(len(respNonce))>>8), byte(len(respNonce))) //nolint:gosec // G115: respNonce is max(Nn, Nk) ≤ 32 bytes
	return append(aad, respNonce...)
}

// IsMediaType reports whether an HTTP Content-Type / Accept header value
// names mediaType, tolerating case and trailing parameters — the strict
// envelope match shared by the client, relay, and target sides (RFC 9230
// §4.1/§4.3: the media type is "application/oblivious-dns-message").
func IsMediaType(value, mediaType string) bool {
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = value[:i]
	}
	return strings.EqualFold(strings.TrimSpace(value), mediaType)
}

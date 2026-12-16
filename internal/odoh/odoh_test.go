package odoh

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"codeberg.org/miekg/dns/dnshttp"
	"golang.org/x/crypto/hkdf"
)

// odoh-go interop vectors (github.com/cloudflare/odoh-go
// v1.0.1-0.20230926114050 — the library routedns uses), generated with the
// scratch program under seed 32×0xA7.  The query is RFC 1035: id=0x1234,
// RD=1, QDCOUNT=1, example.com A IN.
const (
	odohGoConfigsHex = "002c000100280020000100010020bbee6e89f91211651cdc9b9c5c4501c42636e908b047f35ee0f1b462b4b70c44"
	odohGoKeyIDHex   = "01842eab71b69761b0bd88330ee112302209a2c1b4267fa399ad9f11f93eeeb9"
	odohGoQueryHex   = "01002001842eab71b69761b0bd88330ee112302209a2c1b4267fa399ad9f11f93eeeb90051edff173391c749eee061bbe46a954895e768d94b0adfc77b2b0b38c4657b615c25073dccbb57f8211b2b64ce626ea82e9f7a568d97bf17adcfd0f6c531362de67ec183456b0c5a26dce09b3a659eb88847"
	odohGoDNSHex     = "123401000001000000000000076578616d706c6503636f6d0000010001"
)

// The tests embed an independent RFC 9180 HPKE base-mode reference
// implementation (stdlib crypto/ecdh + x/crypto/hkdf — deliberately NOT the
// circl suite used by the production code) so both encryption directions are
// verified against the specification rather than merely against themselves.

// refLabeledExtract implements RFC 9180 §4 LabeledExtract.
// suiteSize is the KDF output length Nh for HKDF-SHA256 — the only suite
// KDF used by the default configuration (the cross-implementation vectors
// expand to this length).
const suiteSize = 32

func refLabeledExtract(t *testing.T, suiteID, salt []byte, label string, ikm []byte) []byte {
	t.Helper()
	labeled := make([]byte, 0, len("HPKE-v1")+len(suiteID)+len(label)+len(ikm))
	labeled = append(labeled, "HPKE-v1"...)
	labeled = append(labeled, suiteID...)
	labeled = append(labeled, label...)
	labeled = append(labeled, ikm...)
	return hkdf.Extract(sha256.New, labeled, salt)
}

// refLabeledExpand implements RFC 9180 §4 LabeledExpand.
func refLabeledExpand(t *testing.T, suiteID, prk []byte, label string, contextInfo []byte, length int) []byte {
	t.Helper()
	info := binary.BigEndian.AppendUint16(nil, uint16(length)) //nolint:gosec // G115: L ≤ 255*Nh per RFC 9180
	info = append(info, "HPKE-v1"...)
	info = append(info, suiteID...)
	info = append(info, label...)
	info = append(info, contextInfo...)
	r := hkdf.Expand(sha256.New, prk, info)
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		t.Fatalf("refLabeledExpand: %v", err)
	}
	return out
}

// refHPKEContext derives the base-mode key schedule for an HPKE exchange
// (RFC 9180 §5.1): returns the AEAD, base nonce, and exporter secret.
func refHPKEContext(t *testing.T, sharedSecret, info []byte) (aead cipher.AEAD, baseNonce, exporter []byte) {
	t.Helper()
	// RFC 9180 §5.1: hpke_suite_id = "HPKE" || kem_id || kdf_id || aead_id.
	suiteID := append([]byte("HPKE"),
		byte(DefaultKEMID>>8), byte(DefaultKEMID),
		byte(DefaultKDFID>>8), byte(DefaultKDFID),
		byte(DefaultAEADID>>8), byte(DefaultAEADID))

	pskIDHash := refLabeledExtract(t, suiteID, nil, "psk_id_hash", nil)
	infoHash := refLabeledExtract(t, suiteID, nil, "info_hash", info)
	context := append(append([]byte{0x00}, pskIDHash...), infoHash...)
	secret := refLabeledExtract(t, suiteID, sharedSecret, "secret", nil)
	key := refLabeledExpand(t, suiteID, secret, "key", context, 16)
	baseNonce = refLabeledExpand(t, suiteID, secret, "base_nonce", context, 12)
	exporter = refLabeledExpand(t, suiteID, secret, "exp", context, suiteSize)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	aead, err = cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	return aead, baseNonce, exporter
}

// refEncapTo runs the RFC 9180 §4.1 DHKEM encap against a fixed recipient
// public key and returns (enc, shared_secret).
func refEncapTo(t *testing.T, pkR []byte) (enc, sharedSecret []byte) {
	t.Helper()
	curve := ecdh.X25519()
	skE, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ephemeral key: %v", err)
	}
	enc = skE.PublicKey().Bytes()
	dh, err := skE.ECDH(mustRefPubKey(t, pkR))
	if err != nil {
		t.Fatalf("dh: %v", err)
	}
	kemSuiteID := append([]byte("KEM"), byte(DefaultKEMID>>8), byte(DefaultKEMID))
	kemContext := append(append([]byte{}, enc...), pkR...)
	eaePrk := refLabeledExtract(t, kemSuiteID, nil, "eae_prk", dh)
	sharedSecret = refLabeledExpand(t, kemSuiteID, eaePrk, "shared_secret", kemContext, suiteSize)
	return enc, sharedSecret
}

// refDecapAsTarget acts as the HPKE receiver: derives the shared secret from
// (enc, skR) per RFC 9180 §4.1 Decap.
func refDecapAsTarget(t *testing.T, enc []byte, sk *KeyPair) []byte {
	t.Helper()
	skBytes, err := sk.sk.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal target private key: %v", err)
	}
	priv, err := ecdh.X25519().NewPrivateKey(skBytes)
	if err != nil {
		t.Fatalf("ref priv key: %v", err)
	}
	pkR := priv.PublicKey().Bytes()
	dh, err := priv.ECDH(mustRefPubKey(t, enc))
	if err != nil {
		t.Fatalf("ref dh: %v", err)
	}
	kemSuiteID := append([]byte("KEM"), byte(DefaultKEMID>>8), byte(DefaultKEMID))
	kemContext := append(append([]byte{}, enc...), pkR...)
	eaePrk := refLabeledExtract(t, kemSuiteID, nil, "eae_prk", dh)
	return refLabeledExpand(t, kemSuiteID, eaePrk, "shared_secret", kemContext, suiteSize)
}

// refSealQuery encrypts a query with the reference HPKE (RFC 9230 §6.2
// encrypt_query_body) and returns the full ObliviousDoHMessage envelope plus
// the reference view of the exporter secret and query plaintext, which
// refOpenResponse needs to open the answer sealed for this client.
func refSealQuery(t *testing.T, kp *KeyPair, dnsMessage []byte) (msg *Message, exporter, plain []byte) {
	t.Helper()
	enc, ss := refEncapTo(t, kp.cfg.PublicKey)
	aead, baseNonce, exporter := refHPKEContext(t, ss, []byte(infoQuery))
	keyID := kp.cfg.KeyID()
	plain = (&Plaintext{DNSMessage: dnsMessage}).Marshal()
	ct := aead.Seal(nil, baseNonce, plain, queryAAD(keyID))
	encrypted := append(append([]byte{}, enc...), ct...)
	return &Message{Type: MessageTypeQuery, KeyID: keyID, EncryptedMessage: encrypted}, exporter, plain
}

// refOpenQuery decrypts a ZJDNS-sealed query envelope with the reference
// HPKE receiver (RFC 9180 §4.1 + §5.1) and returns the plaintext.
func refOpenQuery(t *testing.T, kp *KeyPair, m *Message) []byte {
	t.Helper()
	encLen := 32 // X25519 public key size
	enc := m.EncryptedMessage[:encLen]
	ct := m.EncryptedMessage[encLen:]
	ss := refDecapAsTarget(t, enc, kp)
	aead, baseNonce, _ := refHPKEContext(t, ss, []byte(infoQuery))
	pt, err := aead.Open(nil, baseNonce, ct, queryAAD(m.KeyID))
	if err != nil {
		t.Fatalf("ref open query: %v", err)
	}
	return pt
}

// refOpenResponse replicates the HPKE context Export — the "sec" LabeledExpand
// carries the RFC 9180 §5.3 I2OSP(L,2) length prefix, as implemented
// identically by circl, cisco/go-hpke, and odoh-go — and then derives the
// RFC 9230 §6.2 response key material to open a ZJDNS-sealed response.
func refOpenResponse(t *testing.T, exporterSecret, queryPlaintext []byte, m *Message) []byte {
	t.Helper()
	suiteID := append([]byte("HPKE"),
		byte(DefaultKEMID>>8), byte(DefaultKEMID),
		byte(DefaultKDFID>>8), byte(DefaultKDFID),
		byte(DefaultAEADID>>8), byte(DefaultAEADID))
	sec := refLabeledExpand(t, suiteID, exporterSecret, "sec", []byte(infoResponse), 16)
	key, nonce, err := deriveSecrets(DefaultKDFID, DefaultAEADID, sec, queryPlaintext, m.KeyID)
	if err != nil {
		t.Fatalf("ref derive secrets: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	pt, err := gcm.Open(nil, nonce, m.EncryptedMessage, responseAAD(m.KeyID))
	if err != nil {
		t.Fatalf("ref open response: %v", err)
	}
	return pt
}

func mustRefPubKey(t *testing.T, raw []byte) *ecdh.PublicKey {
	t.Helper()
	pk, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		t.Fatalf("ref pub key: %v", err)
	}
	return pk
}

// allZeroBytes reports whether b is empty or entirely zero — the RFC 9230
// §6.1 padding rule.
func allZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// --- behavior tests ---------------------------------------------------------

func testKeyPair(t *testing.T) *KeyPair {
	t.Helper()
	seed := bytes.Repeat([]byte{0x5A}, keySeedSize)
	kp, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, seed)
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	return kp
}

func TestRoundTrip(t *testing.T) {
	kp := testKeyPair(t)
	ring := NewKeyRing(kp)

	dns := []byte("\x00\x00\x00\x00fake-dns-query")
	qmsg, qctx, err := SealQuery(dns, kp.cfg)
	if err != nil {
		t.Fatalf("SealQuery: %v", err)
	}
	if qmsg.Type != MessageTypeQuery {
		t.Fatalf("query type = %#x, want 0x01", qmsg.Type)
	}
	plain, rctx, err := OpenQuery(qmsg, ring)
	if err != nil {
		t.Fatalf("OpenQuery: %v", err)
	}
	// RFC 8467 §4.1 via RFC 9230 §6.1/§11: the sealed query plaintext is
	// 128-octet aligned, and its padding is all zeros.
	if (plaintextHeaderSize+len(plain.DNSMessage)+len(plain.Padding))%queryPaddingBlock != 0 {
		t.Fatalf("query plaintext length %d not %d-aligned",
			plaintextHeaderSize+len(plain.DNSMessage)+len(plain.Padding), queryPaddingBlock)
	}
	if !bytes.Equal(plain.DNSMessage, dns) || !allZeroBytes(plain.Padding) {
		t.Fatalf("decrypted query mismatch: dns=%q pad non-zero", plain.DNSMessage)
	}

	respDNS := []byte("\x00\x00\x84\x00fake-dns-answer")
	rmsg, err := rctx.SealResponse(respDNS)
	if err != nil {
		t.Fatalf("SealResponse: %v", err)
	}
	if rmsg.Type != MessageTypeResponse {
		t.Fatalf("response type = %#x, want 0x02", rmsg.Type)
	}
	got, err := qctx.OpenResponse(rmsg)
	if err != nil {
		t.Fatalf("OpenResponse: %v", err)
	}
	if !bytes.Equal(got, respDNS) {
		t.Fatalf("decrypted answer mismatch: %q", got)
	}
}

// TestRefSealsQueryZJDNSOpens pins the target decryption path against the
// independent RFC 9180 reference implementation, and the answer sealed by
// the ZJDNS target against the reference RFC 9230 response derivation.
func TestRefSealsQueryZJDNSOpens(t *testing.T) {
	kp := testKeyPair(t)
	ring := NewKeyRing(kp)

	dns := []byte("\x00\x1a\x00\x00reference-sealed-query")
	qmsg, refExporter, refPlain := refSealQuery(t, kp, dns)
	plain, rctx, err := OpenQuery(qmsg, ring)
	if err != nil {
		t.Fatalf("OpenQuery(reference query): %v", err)
	}
	if !bytes.Equal(plain.DNSMessage, dns) {
		t.Fatalf("decrypted reference query mismatch: %q", plain.DNSMessage)
	}

	respDNS := []byte("\x00\x1a\x84\x00reference-answer")
	rmsg, err := rctx.SealResponse(respDNS)
	if err != nil {
		t.Fatalf("SealResponse: %v", err)
	}
	got := refOpenResponse(t, refExporter, refPlain, rmsg)
	if !bytes.Equal(got, (&Plaintext{DNSMessage: respDNS}).Marshal()) {
		t.Fatalf("reference response mismatch: %q", got)
	}
}

// TestZJDNSSealsQueryRefOpens pins the client encryption path: the reference
// HPKE receiver must decrypt a ZJDNS-sealed query, and the reference RFC 9230
// response derivation must open a ZJDNS-sealed answer.
func TestZJDNSSealsQueryRefOpens(t *testing.T) {
	kp := testKeyPair(t)
	ring := NewKeyRing(kp)

	dns := []byte("\x00\x1a\x00\x00zjdns-sealed-query")
	qmsg, qctx, err := SealQuery(dns, kp.cfg)
	if err != nil {
		t.Fatalf("SealQuery: %v", err)
	}
	// The client pads its query plaintext (RFC 8467 §4.1), so the reference
	// receiver sees a padded plaintext — parse it before comparing.
	refPlain, err := ParsePlaintext(refOpenQuery(t, kp, qmsg))
	if err != nil {
		t.Fatalf("parse padded query plaintext: %v", err)
	}
	if !bytes.Equal(refPlain.DNSMessage, dns) || !allZeroBytes(refPlain.Padding) {
		t.Fatalf("reference decrypt of ZJDNS query mismatch: dns=%q pad non-zero", refPlain.DNSMessage)
	}

	_, rctx, err := OpenQuery(qmsg, ring)
	if err != nil {
		t.Fatalf("OpenQuery: %v", err)
	}
	respDNS := []byte("\x00\x1a\x84\x00zjdns-answer")
	rmsg, err := rctx.SealResponse(respDNS)
	if err != nil {
		t.Fatalf("SealResponse: %v", err)
	}
	got, err := qctx.OpenResponse(rmsg)
	if err != nil {
		t.Fatalf("OpenResponse: %v", err)
	}
	if !bytes.Equal(got, respDNS) {
		t.Fatalf("roundtrip answer mismatch: %q", got)
	}
}

// TestSealQueryPadsQueryPlaintext pins the RFC 8467 §4.1 client padding:
// every sealed query plaintext is 128-octet aligned with all-zero padding,
// whatever the DNS message size, including sizes already near a block
// boundary (RFC 9230 §6.1: zero padding only; responses stay unpadded —
// the cross-implementation vectors pin those byte-exactly).
func TestSealQueryPadsQueryPlaintext(t *testing.T) {
	kp := testKeyPair(t)
	ring := NewKeyRing(kp)

	for _, size := range []int{1, 12, 40, 123, 124, 125, 127, 128, 4096} {
		dns := bytes.Repeat([]byte{0xAB}, size)
		qmsg, _, err := SealQuery(dns, kp.cfg)
		if err != nil {
			t.Fatalf("SealQuery(size %d): %v", size, err)
		}
		plain, _, err := OpenQuery(qmsg, ring)
		if err != nil {
			t.Fatalf("OpenQuery(size %d): %v", size, err)
		}
		total := plaintextHeaderSize + len(plain.DNSMessage) + len(plain.Padding)
		if total%queryPaddingBlock != 0 {
			t.Fatalf("size %d: plaintext length %d not %d-aligned", size, total, queryPaddingBlock)
		}
		if !bytes.Equal(plain.DNSMessage, dns) || !allZeroBytes(plain.Padding) {
			t.Fatalf("size %d: decrypted query mismatch (dns len %d, non-zero padding)", size, len(plain.DNSMessage))
		}
	}
}

// TestUnknownKeyID pins the RFC 9230 §8 lookup failure: a query whose key_id
// matches no loaded key fails with ErrUnknownKeyID (HTTP 401), not a generic
// decrypt error.
func TestUnknownKeyID(t *testing.T) {
	kp := testKeyPair(t)
	other, err := NewKeyPair()
	if err != nil {
		t.Fatalf("NewKeyPair: %v", err)
	}
	qmsg, _, err := SealQuery([]byte("\x00\x00\x00\x00q"), other.Config())
	if err != nil {
		t.Fatalf("SealQuery: %v", err)
	}
	_, _, err = OpenQuery(qmsg, NewKeyRing(kp))
	if !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("OpenQuery error = %v, want ErrUnknownKeyID", err)
	}
}

// TestKeyIDDeterminism pins the seed-derived key pair: identical seeds yield
// identical published configs and key ids; different seeds differ.
func TestKeyIDDeterminism(t *testing.T) {
	seed := bytes.Repeat([]byte{0x77}, keySeedSize)
	a, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, seed)
	if err != nil {
		t.Fatalf("seed A: %v", err)
	}
	b, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, seed)
	if err != nil {
		t.Fatalf("seed B: %v", err)
	}
	if !bytes.Equal(a.Config().PublicKey, b.Config().PublicKey) || !bytes.Equal(a.KeyID(), b.KeyID()) || !bytes.Equal(a.Configs(), b.Configs()) {
		t.Fatal("same seed must derive an identical key pair")
	}
	c, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, bytes.Repeat([]byte{0x78}, keySeedSize))
	if err != nil {
		t.Fatalf("seed C: %v", err)
	}
	if bytes.Equal(a.KeyID(), c.KeyID()) {
		t.Fatal("different seeds must derive different key ids")
	}
}

// TestConfigsRoundTrip pins the ObliviousDoHConfigs codec: the served blob
// parses back to the same key, unknown-version and unsupported-suite entries
// are skipped (RFC 9230 §5), and truncated input is rejected.
func TestConfigsRoundTrip(t *testing.T) {
	kp := testKeyPair(t)

	parsed, err := ParseConfigs(kp.Configs())
	if err != nil {
		t.Fatalf("ParseConfigs: %v", err)
	}
	if len(parsed) != 1 || parsed[0].Version != ConfigVersion || parsed[0].Contents.KEMID != DefaultKEMID ||
		!bytes.Equal(parsed[0].Contents.PublicKey, kp.Config().PublicKey) {
		t.Fatalf("configs roundtrip mismatch: %+v", parsed)
	}
	// The key_id in the parsed entry matches the key pair's.
	if !bytes.Equal(parsed[0].Contents.KeyID(), kp.KeyID()) {
		t.Fatal("parsed config key_id mismatch")
	}

	// Foreign entry first (unknown version), then an unsupported-suite entry
	// (bogus KEM id, valid version), then ours — only ours must survive.
	foreign := MarshalConfigs([]ConfigEntry{{Version: 0xFFFF, Contents: kp.Config()}})
	bogusContents := append([]byte{0xAB, 0xCD, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20}, kp.Config().PublicKey...)
	bogus := binary.BigEndian.AppendUint16(nil, ConfigVersion)
	bogus = binary.BigEndian.AppendUint16(bogus, uint16(len(bogusContents))) //nolint:gosec // G115: test fixture, length is uint16-bounded
	bogus = append(bogus, bogusContents...)
	ours := kp.Configs()

	blob := binary.BigEndian.AppendUint16(nil, uint16(len(foreign)-2+len(bogus)+len(ours)-2)) //nolint:gosec // G115: test fixture, length is uint16-bounded
	blob = append(blob, foreign[2:]...)
	blob = append(blob, bogus...)
	blob = append(blob, ours[2:]...)

	skipped, err := ParseConfigs(blob)
	if err != nil {
		t.Fatalf("ParseConfigs(mixed): %v", err)
	}
	if len(skipped) != 1 || !bytes.Equal(skipped[0].Contents.PublicKey, kp.Config().PublicKey) {
		t.Fatalf("foreign entries must be skipped: %+v", skipped)
	}

	if _, err := ParseConfigs([]byte{0x00}); err == nil {
		t.Fatal("short config list must fail")
	}

	// ObliviousDoHConfigs is exactly 2 + total_length bytes (RFC 9230 §5):
	// a byte past the declared length is not part of the structure.
	trailing := append(append([]byte(nil), kp.Configs()...), 0x0a)
	if _, err := ParseConfigs(trailing); err == nil {
		t.Fatal("trailing byte after the config list must fail")
	}
}

// TestParseMessageRejectsGarbage pins envelope parser bounds checks.
func TestParseMessageRejectsGarbage(t *testing.T) {
	valid := (&Message{Type: MessageTypeQuery, KeyID: []byte{1, 2}, EncryptedMessage: []byte{3, 4, 5}}).Marshal()

	if _, err := ParseMessage(valid[:3]); err == nil {
		t.Fatal("short envelope must fail")
	}
	if _, err := ParseMessage(append(valid, 0x00)); err == nil {
		t.Fatal("trailing bytes must fail")
	}
	if _, err := ParseMessage([]byte{MessageTypeQuery, 0xFF, 0xFF, 1, 2}); err == nil {
		t.Fatal("truncated key id must fail")
	}
	m, err := ParseMessage(valid)
	if err != nil || m.Type != MessageTypeQuery || !bytes.Equal(m.KeyID, []byte{1, 2}) || !bytes.Equal(m.EncryptedMessage, []byte{3, 4, 5}) {
		t.Fatalf("valid envelope parse mismatch: %+v err=%v", m, err)
	}
}

// TestParsePlaintextPaddingRules pins the all-zero padding validation
// (RFC 9230 §6.1: padding MUST contain all zeros) and length bounds.
func TestParsePlaintextPaddingRules(t *testing.T) {
	valid := (&Plaintext{DNSMessage: []byte{1, 2, 3}, Padding: []byte{0, 0}}).Marshal()
	p, err := ParsePlaintext(valid)
	if err != nil || !bytes.Equal(p.DNSMessage, []byte{1, 2, 3}) {
		t.Fatalf("valid plaintext mismatch: %+v err=%v", p, err)
	}

	bad := append([]byte{}, valid...)
	bad[len(bad)-1] = 0x01
	if _, err := ParsePlaintext(bad); err == nil {
		t.Fatal("non-zero padding must fail")
	}
	if _, err := ParsePlaintext(valid[:len(valid)-1]); err == nil {
		t.Fatal("truncated padding must fail")
	}
	empty := (&Plaintext{DNSMessage: []byte{1}}).Marshal()
	if _, err := ParsePlaintext(empty[:1]); err == nil {
		t.Fatal("short plaintext must fail")
	}
	if _, err := ParsePlaintext([]byte{0x00, 0x00, 0x00, 0x00}); err == nil {
		t.Fatal("empty dns message must fail")
	}
}

func TestODoHGoInterop(t *testing.T) {
	configsBytes := mustHex(t, odohGoConfigsHex)
	configs, err := ParseConfigs(configsBytes)
	if err != nil {
		t.Fatalf("ParseConfigs(odoh-go blob): %v", err)
	}
	if len(configs) != 1 {
		t.Fatalf("parsed %d configs, want 1", len(configs))
	}

	// key_id derivation must match odoh-go byte for byte.
	if !bytes.Equal(configs[0].Contents.KeyID(), mustHex(t, odohGoKeyIDHex)) {
		t.Fatalf("key id mismatch: got %x, want %s", configs[0].Contents.KeyID(), odohGoKeyIDHex)
	}

	// The same seed must reproduce the exact odoh-go key pair.
	kp, err := NewKeyPairFromSeed(DefaultKEMID, DefaultKDFID, DefaultAEADID, bytes.Repeat([]byte{0xA7}, keySeedSize))
	if err != nil {
		t.Fatalf("NewKeyPairFromSeed: %v", err)
	}
	if !bytes.Equal(kp.Config().PublicKey, configs[0].Contents.PublicKey) {
		t.Fatalf("public key mismatch: got %x", kp.Config().PublicKey)
	}
	if !bytes.Equal(kp.Configs(), configsBytes) {
		t.Fatalf("configs blob mismatch: got %x", kp.Configs())
	}

	// An odoh-go-sealed query must decrypt to the pinned DNS message.
	qmsg, err := ParseMessage(mustHex(t, odohGoQueryHex))
	if err != nil {
		t.Fatalf("ParseMessage(odoh-go query): %v", err)
	}
	if !bytes.Equal(qmsg.KeyID, mustHex(t, odohGoKeyIDHex)) {
		t.Fatalf("query key id mismatch: %x", qmsg.KeyID)
	}
	plain, _, err := OpenQuery(qmsg, NewKeyRing(kp))
	if err != nil {
		t.Fatalf("OpenQuery(odoh-go query): %v", err)
	}
	if !bytes.Equal(plain.DNSMessage, mustHex(t, odohGoDNSHex)) {
		t.Fatalf("decrypted odoh-go query mismatch: %x", plain.DNSMessage)
	}
}

// TestIsMediaType pins the strict RFC 9230 §4.1/§4.3 envelope match shared
// by the client, relay, and target sides: case and parameters are tolerated,
// suffix extensions are not.
func TestIsMediaType(t *testing.T) {
	tests := []struct {
		value string
		want  bool
	}{
		{"application/oblivious-dns-message", true},
		{"Application/Oblivious-Dns-Message", true},
		{"application/oblivious-dns-message; charset=x", true},
		{" application/oblivious-dns-message ", true},
		{"application/oblivious-dns-messageX", false},
		{dnshttp.MimeType, false},
		{"", false},
	}
	for _, tc := range tests {
		if got := IsMediaType(tc.value, "application/oblivious-dns-message"); got != tc.want {
			t.Errorf("IsMediaType(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex vector: %v", err)
	}
	return b
}

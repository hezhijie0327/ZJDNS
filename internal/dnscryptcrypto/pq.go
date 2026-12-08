package dnscryptcrypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/cloudflare/circl/kem/xwing"
	"golang.org/x/crypto/hkdf"
)

// TicketPlaintext is the decoded ticket plaintext. It carries every field
// EncodeTicketPlaintext writes — including esVersion, serial, ts-end, and
// peHash — so the ticket's profile/version/serial binding is enforced by
// the API itself instead of callers re-indexing the raw bytes.
type TicketPlaintext struct {
	ESVersion      [2]byte
	ClientMagic    [ClientMagicSize]byte
	ResumeSecret   [SharedKeySize]byte
	Serial         uint32
	TSEnd          uint32
	Expiry         uint32
	ProfileExtHash [32]byte
}

// pqSeedLabel is the domain-separation label of the PQ seed derivation
// used by DerivePQKeysFromSigningSeed.
const pqSeedLabel = "DNSCrypt-PQ-seed-v2"

// pqProfileExt is the pre-built, immutable PQ profile extension payload.
// Content is invariant — allocated once to avoid per-certificate heap alloc.
var pqProfileExt = func() []byte {
	ext := make([]byte, PQProfileExtSize)
	copy(ext[0:3], "PQD")
	ext[3] = 0x01
	ext[4] = PQESVersion[0]
	ext[5] = PQESVersion[1]
	ext[6] = 0x01
	ext[7] = 0x01
	binary.BigEndian.PutUint16(ext[8:10], PQPublicKeySize)
	binary.BigEndian.PutUint16(ext[10:12], PQCiphertextSize)
	return ext
}()

// Pre-computed SHA-256 of the PQ profile extension bytes — deterministic.
var (
	cachedProfileExtensionHash = sha256.Sum256(PQProfileExtension())
	// zeroPrefix is a ClientMagicSize-1 zero array used by the PQ
	// client-magic QUIC-collision check.
	zeroPrefix [ClientMagicSize - 1]byte
)

// HKDFSHA256 derives outLen bytes from ikm via HKDF-SHA256 with the given salt and info.
func HKDFSHA256(salt, ikm, info []byte, outLen int) ([]byte, error) {
	r := hkdf.New(sha256.New, ikm, salt, info)
	out := make([]byte, outLen)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

// PQProfileExtension returns the pre-built PQ profile extension payload.
// The returned slice shares storage with pqProfileExt, which is immutable —
// the init-time closure allocates once and never mutates.
func PQProfileExtension() []byte {
	return pqProfileExt // immutable, safe to share
}

// PQCertContext builds the PQ certificate context bytes from the raw binary certificate, or nil if the certificate is too short to carry the PQ extension.
func PQCertContext(binCert []byte) []byte {
	// Exported function with no documented length contract: guard the fixed
	// offsets — a short input would panic with index-out-of-range.
	if len(binCert) < CertPQExtOff+CertPQExtLen {
		return nil
	}
	ctx := make([]byte, 0, 14+
		2+2+ // es-version + minor
		CertPQPkLen+ClientMagicSize+
		4+4+4+ // serial + ts-start + ts-end
		CertPQExtLen)
	ctx = append(ctx, "DNSCrypt-PQ-v1"...)
	ctx = append(ctx, binCert[CertESVersionOff:CertESVersionOff+2]...)           // es-version
	ctx = append(ctx, binCert[CertMinorOff:CertMinorOff+2]...)                   // protocol-minor-version
	ctx = append(ctx, binCert[CertPQPkOff:CertPQPkOff+CertPQPkLen]...)           // resolver-pk
	ctx = append(ctx, binCert[CertPQMagicOff:CertPQMagicOff+ClientMagicSize]...) // client-magic
	ctx = append(ctx, binCert[CertPQSerialOff:CertPQSerialOff+4]...)             // serial
	ctx = append(ctx, binCert[CertPQTSOff:CertPQTSOff+4]...)                     // ts-start
	ctx = append(ctx, binCert[CertPQTEEnd:CertPQTEEnd+4]...)                     // ts-end
	ctx = append(ctx, binCert[CertPQExtOff:CertPQExtOff+CertPQExtLen]...)        // extensions
	return ctx
}

// PQDeriveSharedKey derives the PQ shared key from the KEM shared secret, client magic, certificate context, and ciphertext.
func PQDeriveSharedKey(kemSS []byte, clientMagic [8]byte, certContext, ct []byte) ([SharedKeySize]byte, error) {
	salt := make([]byte, 0, 10)
	salt = append(salt, PQESVersion[0], PQESVersion[1])
	salt = append(salt, clientMagic[:]...)
	info := make([]byte, 0, len(certContext)+len(ct))
	info = append(info, certContext...)
	info = append(info, ct...)
	var key [SharedKeySize]byte
	hkdfOut, err := HKDFSHA256(salt, kemSS, info, SharedKeySize)
	if err != nil {
		return [SharedKeySize]byte{}, err
	}
	copy(key[:], hkdfOut)
	return key, nil
}

// PQResumeSecret derives the resume secret from the shared key, client magic, and client nonce.
func PQResumeSecret(sharedKey [SharedKeySize]byte, clientMagic [8]byte, clientNonce []byte) ([SharedKeySize]byte, error) {
	salt := make([]byte, 0, 8+len(clientNonce))
	salt = append(salt, clientMagic[:]...)
	salt = append(salt, clientNonce...)
	var out [SharedKeySize]byte
	hkdfOut, err := HKDFSHA256(salt, sharedKey[:], []byte("DNSCrypt-PQ-resume-secret-v1"), SharedKeySize)
	if err != nil {
		return [SharedKeySize]byte{}, err
	}
	copy(out[:], hkdfOut)
	return out, nil
}

// PQResumedSharedKey reconstructs the shared key from a resume secret, client magic, client nonce, and ticket.
func PQResumedSharedKey(resumeSecret [SharedKeySize]byte, clientMagic [8]byte, clientNonce, ticket []byte) ([SharedKeySize]byte, error) {
	salt := make([]byte, 0, 8+len(clientNonce))
	salt = append(salt, clientMagic[:]...)
	salt = append(salt, clientNonce...)
	th := sha256.Sum256(ticket)
	info := make([]byte, 0, 27+32)
	info = append(info, "DNSCrypt-PQ-resumed-query-v1"...)
	info = append(info, th[:]...)
	var key [SharedKeySize]byte
	hkdfOut, err := HKDFSHA256(salt, resumeSecret[:], info, SharedKeySize)
	if err != nil {
		return [SharedKeySize]byte{}, err
	}
	copy(key[:], hkdfOut)
	return key, nil
}

// PQEncapsulate runs the X-Wing KEM encapsulate with the given public key, returning the shared secret and ciphertext.
func PQEncapsulate(pk []byte) (kemSS, ct []byte, err error) {
	// circl's Encapsulate panics on wrong-length input (PublicKeySize) —
	// validate first so a malformed packet degrades to an error instead of
	// crashing the process (mirrors PQDecapsulate's guard).
	if len(pk) != xwing.PublicKeySize {
		return nil, nil, ErrPQInvalidTicket
	}
	return xwing.Encapsulate(pk, nil)
}

// PQDecapsulate runs the X-Wing KEM decapsulate with the given ciphertext and secret key, returning the shared secret.
func PQDecapsulate(ct, sk []byte) (kemSS []byte, err error) {
	// circl's Decapsulate panics on wrong-length input (PrivateKeySize /
	// CiphertextSize): validate first so a malformed packet degrades to an
	// error instead of crashing the process.
	if len(ct) != PQCiphertextSize || len(sk) != xwing.PrivateKeySize {
		return nil, ErrPQInvalidTicket
	}
	return xwing.Decapsulate(ct, sk), nil
}

// DerivePQKeysFromSigningSeed deterministically derives an X-Wing keypair for
// one certificate window from the provider Ed25519 SIGNING seed and the
// certificate window start (ts_start):
//
//	pq_seed = SHA-256("DNSCrypt-PQ-seed-v2" || provider_signing_seed || ts_start_u32_be)
//	xwing_sk, xwing_pk = xwing.DeriveKeyPairPacked(pq_seed)
//
// The PQ component deliberately does NOT derive from the classical X25519
// secret (the reference encrypted-dns-server's stateless convenience
// derivation, SHA-256("DNSCrypt-PQ-seed-v1" || resolver_sk)).  Under that
// scheme a quantum break of X25519 — recovering the classical secret from
// the public key — exposes the PQ seed too, both X-Wing components fall,
// and the hybrid provides zero post-quantum protection, defeating its
// purpose.  The signing seed is the trust anchor whose compromise is
// game-over regardless, so independence from the classical key is preserved;
// binding ts_start keeps the derivation deterministic per (identity,
// window), so a restart re-derives the same PQ keys matching the persisted
// certificate without any on-disk format change.
func DerivePQKeysFromSigningSeed(signingSeed []byte, tsStart uint32) (pk, sk []byte) {
	input := make([]byte, 0, len(pqSeedLabel)+len(signingSeed)+4)
	input = append(input, pqSeedLabel...)
	input = append(input, signingSeed...)
	input = binary.BigEndian.AppendUint32(input, tsStart)
	seed := sha256.Sum256(input)
	sk, pk = xwing.DeriveKeyPairPacked(seed[:])
	return pk, sk
}

// PQCertClientMagic derives the client magic for a PQ certificate from the
// X-Wing public key, matching the official encrypted-dns-server derivation:
// the first 8 bytes of SHA-256(pq_public_key).  A magic whose first 7 bytes
// are zero (collides with QUIC 0-RTT demultiplexing — RFC 9443 §3, which
// assigns first-byte ranges on shared UDP sockets; the DNSCrypt spec cites
// RFC 9000 for the same concern) or that equals PQResumeMagic
// (would misroute resumed queries) is flipped to a safe alternative.
func PQCertClientMagic(pqPublicKey []byte) [ClientMagicSize]byte {
	var magic [ClientMagicSize]byte
	h := sha256.Sum256(pqPublicKey)
	copy(magic[:], h[:ClientMagicSize])
	if bytes.Equal(magic[:ClientMagicSize-1], zeroPrefix[:]) || magic == PQResumeMagic {
		magic[0] ^= 0xff
	}
	return magic
}

// ---------------------------------------------------------------------------
// Ticket encryption (server-side)
// ---------------------------------------------------------------------------

// PQSealTicket encrypts and authenticates the ticket plaintext with XChaCha20-Poly1305 under key/keyID.
func PQSealTicket(key [XchachaKeySize]byte, keyID [TicketKeyIDSize]byte, nonce [XchachaNonceSize]byte, plaintext []byte) ([]byte, error) {
	ct, err := XchachaSeal(nil, nonce[:], plaintext, key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, TicketKeyIDSize+XchachaNonceSize+len(ct))
	copy(out[:TicketKeyIDSize], keyID[:])
	copy(out[TicketKeyIDSize:TicketKeyIDSize+XchachaNonceSize], nonce[:])
	copy(out[TicketKeyIDSize+XchachaNonceSize:], ct)
	return out, nil
}

// PQOpenTicket decrypts and authenticates a ticket.  The ticket key is
// server-wide and derived from the provider signing key; the caller holds
// a two-generation ring (current + previous) and tries both on resume —
// TK rotates on the certificate-renewal cadence.
func PQOpenTicket(key *[XchachaKeySize]byte, keyID *[TicketKeyIDSize]byte, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < TicketKeyIDSize+XchachaNonceSize+TagSize {
		return nil, ErrPQInvalidTicket
	}
	var tk *[XchachaKeySize]byte
	if bytes.Equal(ciphertext[:TicketKeyIDSize], keyID[:]) {
		tk = key
	} else {
		return nil, ErrPQInvalidTicket
	}
	var nonce [XchachaNonceSize]byte
	copy(nonce[:], ciphertext[TicketKeyIDSize:TicketKeyIDSize+XchachaNonceSize])
	res, err := XchachaOpen(nil, nonce[:], ciphertext[TicketKeyIDSize+XchachaNonceSize:], tk[:])
	if err != nil {
		return nil, err
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Control block (response-side)
// ---------------------------------------------------------------------------

// PQBuildControlBlock packs a ticket and its lifetime into the PQ control-block wire format.
func PQBuildControlBlock(ticket []byte, lifetime uint32) []byte {
	blockLen := 4 + 1 + 4 + 2 + len(ticket)
	buf := make([]byte, blockLen)
	copy(buf[0:4], PQControlMagic[:])
	buf[4] = 0x01
	binary.BigEndian.PutUint32(buf[5:9], lifetime)
	binary.BigEndian.PutUint16(buf[9:11], uint16(len(ticket))) //nolint:gosec // G115: ticket length bounded
	copy(buf[11:], ticket)
	return buf
}

// PQParseControlBlock unpacks a PQ control block into its ticket and lifetime.
func PQParseControlBlock(control []byte) (ticket []byte, lifetime uint32, err error) {
	if len(control) < 11 {
		return nil, 0, ErrPQInvalidTicket
	}
	if !bytes.Equal(control[0:4], PQControlMagic[:]) || control[4] != 0x01 {
		return nil, 0, ErrPQInvalidTicket
	}
	lifetime = binary.BigEndian.Uint32(control[5:9])
	ticketLen := int(binary.BigEndian.Uint16(control[9:11]))
	if 11+ticketLen > len(control) {
		return nil, 0, ErrPQInvalidTicket
	}
	ticket = make([]byte, ticketLen)
	copy(ticket, control[11:11+ticketLen])
	return ticket, lifetime, nil
}

// ---------------------------------------------------------------------------
// Padding
// ---------------------------------------------------------------------------

// PQPad returns packet padded to at least floor bytes using ISO/IEC 7816-4 padding (multiple of 64).
func PQPad(packet []byte, floor int) []byte {
	padded := make([]byte, len(packet), len(packet)+64)
	copy(padded, packet)
	padded = append(padded, 0x80)
	target := max((len(padded)+63)&^63, floor)
	for len(padded) < target {
		padded = append(padded, 0)
	}
	return padded
}

// PQResumedOverhead returns the number of unencrypted header bytes in a resumed
// PQ query: PQResumeMagic(8) + ticket-len(2) + ticket + nonce/2(12) + Tag(16).
func PQResumedOverhead(ticketLen int) int {
	return PQResumeMagicLen + PQTicketLenSize + ticketLen + NonceSize/2 + TagSize
}

// ---------------------------------------------------------------------------
// Ticket plaintext encoding (server-side)
// ---------------------------------------------------------------------------

// ProfileExtensionHash returns SHA-256(PQProfileExtension()).
// The result is computed once at init and cached — PQProfileExtension() returns
// deterministic bytes, so the hash never changes.
func ProfileExtensionHash() [32]byte {
	return cachedProfileExtensionHash
}

// EncodeTicketPlaintext serializes the PQ resume ticket plaintext (86B):
// ResumeSecret(32) + ESVersion(2) + ClientMagic(8) + Serial(4) + TS-end(4)
// + Expiry(4) + ProfileExtHash=SHA-256(profile-ext)(32).  Offsets follow the
// TicketPlaintext* constants below (server/protocol/dnscrypt layout).
func EncodeTicketPlaintext(resumeSecret [SharedKeySize]byte, clientMagic [ClientMagicSize]byte, serial, tsEnd, expiry uint32, peHash [32]byte) []byte {
	buf := make([]byte, TicketPlaintextSize)
	copy(buf[TicketPlaintextSecretOff:TicketPlaintextSecretOff+TicketPlaintextSecretLen], resumeSecret[:])
	copy(buf[TicketPlaintextESOff:TicketPlaintextESOff+TicketPlaintextESLen], PQESVersion[:])
	copy(buf[TicketPlaintextMagicOff:TicketPlaintextMagicOff+TicketPlaintextMagicLen], clientMagic[:])
	binary.BigEndian.PutUint32(buf[TicketPlaintextSerialOff:TicketPlaintextSerialOff+TicketPlaintextSerialLen], serial)
	binary.BigEndian.PutUint32(buf[TicketPlaintextTSEndOff:TicketPlaintextTSEndOff+TicketPlaintextTSEndLen], tsEnd)
	binary.BigEndian.PutUint32(buf[TicketPlaintextExpiryOff:TicketPlaintextExpiryOff+TicketPlaintextExpiryLen], expiry)
	copy(buf[TicketPlaintextPEHashOff:TicketPlaintextPEHashOff+TicketPlaintextPEHashLen], peHash[:])
	return buf
}

// DecodeTicketPlaintext decodes a ticket plaintext buffer.
func DecodeTicketPlaintext(plaintext []byte) (TicketPlaintext, error) {
	var t TicketPlaintext
	if len(plaintext) < TicketPlaintextSize {
		return t, ErrPQInvalidTicket
	}
	copy(t.ESVersion[:], plaintext[TicketPlaintextESOff:TicketPlaintextESOff+TicketPlaintextESLen])
	copy(t.ResumeSecret[:], plaintext[TicketPlaintextSecretOff:TicketPlaintextSecretOff+TicketPlaintextSecretLen])
	copy(t.ClientMagic[:], plaintext[TicketPlaintextMagicOff:TicketPlaintextMagicOff+TicketPlaintextMagicLen])
	t.Serial = binary.BigEndian.Uint32(plaintext[TicketPlaintextSerialOff : TicketPlaintextSerialOff+TicketPlaintextSerialLen])
	t.TSEnd = binary.BigEndian.Uint32(plaintext[TicketPlaintextTSEndOff : TicketPlaintextTSEndOff+TicketPlaintextTSEndLen])
	copy(t.ProfileExtHash[:], plaintext[TicketPlaintextPEHashOff:TicketPlaintextPEHashOff+TicketPlaintextPEHashLen])
	t.Expiry = binary.BigEndian.Uint32(plaintext[TicketPlaintextExpiryOff : TicketPlaintextExpiryOff+TicketPlaintextExpiryLen])
	return t, nil
}

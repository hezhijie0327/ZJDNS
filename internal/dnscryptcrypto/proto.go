// Package dnscrypt implements the DNSCrypt v2 protocol for encrypting DNS
// queries and responses.  It provides both client-side and server-side
// functionality using X25519 key exchange and XChacha20-Poly1305 or
// X-Wing PQ/T hybrid KEM authenticated encryption.
//
// See https://dnscrypt.info/protocol for the protocol specification.
package dnscryptcrypto

import (
	"errors"
	"fmt"
)

// Nonce is a convenient alias for nonce values.
type Nonce = [NonceSize]byte

// CryptoConstruction represents the encryption algorithm used for DNSCrypt.
type CryptoConstruction uint16

const (
	// MaxDNSUDPPacketSize is the largest UDP datagram worth sending over the
	// public internet.  Matches dnscrypt-proxy and the common EDNS0 buffer
	// of 4096 bytes.  Intentionally NOT aliased to pool.RecursiveUDPBuffer
	// Size: that import edge perturbs hot-binary layout (~13% on the query
	// pipeline) — keep the value duplicated with a comment instead.
	MaxDNSUDPPacketSize = 4096

	// MinDNSPacketSize is the minimum possible DNS packet size.
	MinDNSPacketSize = 12 + 5

	// KeySize is the size of X25519 public and secret keys in bytes.
	KeySize = 32

	// SharedKeySize is the size of the shared key used to encrypt/decrypt
	// messages.
	SharedKeySize = 32

	// ClientMagicSize is the size of the client magic in bytes.  ClientMagic
	// is the first 8 bytes of a client query identifying which certificate
	// to use.  It may be a truncated public key.  Two valid certificates
	// cannot share the same client magic value.
	ClientMagicSize = 8

	// NonceSize is the size of the nonce in bytes.  For X25519-XChacha20Poly1305,
	// a 24-byte nonce must not be reused for a given shared secret.
	NonceSize = 24

	// ResolverMagicSize is the size of the resolver magic in bytes.  It is the
	// first 8 bytes of every DNSCrypt response.
	ResolverMagicSize = 8

	// AnonymizedIPLen and AnonymizedPortLen are the target address fields
	// that follow AnonymizedMagic; AnonymizedOverhead is their total with
	// the magic, the per-packet cost an Anonymized DNSCrypt relay adds to
	// the transport budget.
	AnonymizedIPLen    = 16
	AnonymizedPortLen  = 2
	AnonymizedOverhead = 10 + AnonymizedIPLen + AnonymizedPortLen

	// CertByteLength is the standard length of a serialized certificate.
	CertByteLength = 124

	// TagSize is the Poly1305 authentication tag size in bytes.
	TagSize = 16

	// EDNSSize is the overhead reserved for DNSCrypt headers when calculating
	// truncation. It is deliberately >= MinResponseOverhead(XWingPQ): the
	// wire-budget paths must never under-count the PQ frame overhead.
	// (Cross-referenced with ResponseOverhead / MinResponseOverhead below.)
	EDNSSize = 64

	// QueryOverhead is the wire-format overhead for a classical DNSCrypt query:
	// client-magic (8) + public-key (32) + half-nonce (12) + tag (16).
	QueryOverhead = ClientMagicSize + KeySize + NonceSize/2 + TagSize

	// ResponseOverhead is the wire-format overhead for a DNSCrypt response:
	// resolver-magic (8) + nonce (24) + tag (16). Note it OMITS the 1-byte
	// pad delimiter that MinResponseOverhead includes — keep the two in
	// sync when either changes (they feed the anti-amplification budgets).
	ResponseOverhead = ResolverMagicSize + NonceSize + TagSize

	// PQC public key, ciphertext, and certificate sizes for X-Wing PQ/T hybrid KEM.
	PQPublicKeySize  = 1216
	PQCiphertextSize = 1120
	PQCertByteLength = 1320
	PQProfileExtSize = 12

	// PQ query header sizes.
	PQResumeMagicLen = 8
	PQTicketLenSize  = 2

	// XChacha20Poly1305 uses X25519 key exchange with XChacha20-Poly1305 AEAD.
	XChacha20Poly1305 CryptoConstruction = 0x0002

	// XWingPQ uses X-Wing PQ/T hybrid KEM (ML-KEM-768 + X25519) with
	// XChacha20-Poly1305 AEAD.
	XWingPQ CryptoConstruction = 0x0003
)

// CertMagic is the byte sequence that must appear at the beginning of every
// serialized certificate.
var CertMagic = [4]byte{0x44, 0x4e, 0x53, 0x43}

// ResolverMagic is the byte sequence that must appear at the beginning of every
// DNSCrypt response. A fixed array so external callers cannot mutate the
// process-wide response prefix in place (a slice would be writable).
var ResolverMagic = [ResolverMagicSize]byte{0x72, 0x36, 0x66, 0x6e, 0x76, 0x57, 0x6a, 0x38}

// PQResumeMagic is the byte sequence identifying a resumed PQ query (carries
// a resumption ticket instead of a full X-Wing ciphertext).
var PQResumeMagic = [8]byte{'P', 'Q', 'R', 'e', 's', 'u', 'm', 'e'}

// PQControlMagic is the byte sequence identifying a PQ response control block
// carrying a resumption ticket.
var PQControlMagic = [4]byte{'P', 'Q', 'D', 'R'}

// PQESVersion is the wire-format es-version for X-Wing PQ. Derived from
// XWingPQ so the in-memory construction routing and the bytes emitted on the
// wire can never desynchronize.
var PQESVersion = [2]byte{byte(XWingPQ >> 8), byte(XWingPQ)}

// compile-time interface check.
var _ fmt.Stringer = CryptoConstruction(0)

// Sentinel errors for DNSCrypt protocol operations.
var (
	ErrTooShort             = errors.New("dnscrypt: message is too short")
	ErrQueryTooLarge        = errors.New("dnscrypt: query is too large")
	ErrESVersion            = errors.New("dnscrypt: unsupported es-version")
	ErrInvalidDate          = errors.New("dnscrypt: certificate has invalid date range")
	ErrInvalidQuery         = errors.New("dnscrypt: query is invalid and cannot be decrypted")
	ErrInvalidClientMagic   = errors.New("dnscrypt: query contains invalid client magic")
	ErrInvalidResolverMagic = errors.New("dnscrypt: response contains invalid resolver magic")
	ErrInvalidResponse      = errors.New("dnscrypt: response is invalid and cannot be decrypted")
	ErrInvalidPadding       = errors.New("dnscrypt: invalid padding")
	ErrCertTooShort         = errors.New("dnscrypt: certificate is too short")
	ErrCertMagic            = errors.New("dnscrypt: invalid certificate magic")
	ErrClientMagicQUIC      = errors.New("dnscrypt: client magic starts with seven zero bytes — collides with QUIC")
	ErrUnexpectedNonce      = errors.New("dnscrypt: unexpected nonce")
	ErrServerNotStarted     = errors.New("dnscrypt: server is not started")
	ErrServerAlreadyStarted = errors.New("dnscrypt: server is already started")
	ErrPQCertTooShort       = errors.New("dnscrypt: PQ certificate too short")
	ErrPQKeyLength          = errors.New("dnscrypt: PQ public key has wrong length")
	ErrPQInvalidProfileExt  = errors.New("dnscrypt: invalid PQ profile extension")
	ErrPQInvalidTicket      = errors.New("dnscrypt: invalid PQ resumption ticket")
	ErrPQTicketExpired      = errors.New("dnscrypt: PQ resumption ticket expired")
	ErrNoRoomForPadding     = errors.New("dnscrypt: no room for padding delimiter")
	ErrResponseTooLarge     = errors.New("dnscrypt: response too large for UDP budget")
)

// IsPQ reports whether the CryptoConstruction uses post-quantum key exchange.
// AnonymizedMagic opens every Anonymized DNSCrypt packet
// (draft-denis-dprive-dnscrypt §10.2), followed by AnonymizedIPLen bytes of
// target IP (IPv4 mapped) and AnonymizedPortLen bytes of big-endian target
// port.  A var: array composite literals are not constant expressions.
var AnonymizedMagic = [10]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00}

func (c CryptoConstruction) IsPQ() bool {
	return c == XWingPQ
}

// MinResponseOverhead returns the minimum number of bytes the encrypted response
// framing adds beyond the raw DNS payload.  Used for UDP anti-amplification
// budget checks: the encrypted response MUST NOT exceed the client query wire size.
//
//	Classical (XChacha20Poly1305): 8 magic + 24 nonce + 16 tag + 1 pad delimiter = 49
//	PQ (XWingPQ): 8 magic + 24 nonce + 16 tag + 2 control-len + 1 pad delimiter = 51
func MinResponseOverhead(esVersion CryptoConstruction) int {
	const base = ResolverMagicSize + NonceSize + TagSize + 1
	if esVersion.IsPQ() || esVersion > XWingPQ {
		// Unknown constructions default to the LARGER PQ overhead: an
		// over-estimate is always safe for anti-amplification budgeting,
		// while an under-estimate could admit an over-budget response.
		return base + 2
	}
	return base
}

// String implements the fmt.Stringer interface for CryptoConstruction.
func (c CryptoConstruction) String() (s string) {
	switch c {
	case XChacha20Poly1305:
		return "XChacha20Poly1305"
	case XWingPQ:
		return "XWingPQ"
	default:
		return "Unknown"
	}
}

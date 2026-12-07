// Query/response encryption flows (RFC 9230 §6.2, §7, §8): the Client side
// (SealQuery/OpenResponse) and the Target side (OpenQuery/SealResponse).

package odoh

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/hpke"
)

// QueryContext is the client-side HPKE state kept between sealing a query
// and opening its answer (RFC 9230 §6.2 decrypt_response_body).
type QueryContext struct {
	kdfID          uint16
	aeadID         uint16
	nonceLen       int
	exporterSecret []byte
	queryPlaintext []byte
}

// ResponseContext is the target-side HPKE state kept between decrypting a
// query and sealing its answer (RFC 9230 §8 steps 6-8).
type ResponseContext struct {
	kdfID          uint16
	aeadID         uint16
	nonceLen       int
	exporterSecret []byte
	queryPlaintext []byte
}

// Query-padding policy (RFC 8467 §4.1 via RFC 9230 §6.1/§11): the client
// pads the query plaintext so the ciphertext length stops leaking the query
// size to the relay and any observer.  Responses are never padded here —
// response padding stays at the EDNS(0) layer (RFC 7830), and the
// cross-implementation vectors pin response plaintexts byte-exactly.
const (
	// queryPaddingBlock is the RFC 8467 §4.1 query block size: clients
	// SHOULD pad queries to the closest multiple of 128 octets.
	queryPaddingBlock = 128
	// plaintextHeaderSize is the ObliviousDoHMessagePlaintext framing
	// overhead: the two uint16 length prefixes (RFC 9230 §6.1).
	plaintextHeaderSize = 4
)

// SealQuery encrypts a DNS query under the Target config's public key
// (RFC 9230 §6.2 encrypt_query_body, §7).  HPKE setup runs per query with a
// fresh ephemeral key — queries are never reused or cacheable.  Hot-path
// callers should Prepare once and use SealQueryPrepared.
func SealQuery(dnsMessage []byte, cfg Config) (*Message, *QueryContext, error) {
	p, err := cfg.Prepare()
	if err != nil {
		return nil, nil, err
	}
	return SealQueryPrepared(dnsMessage, &p)
}

// SealQueryPrepared is SealQuery against a cached PreparedConfig — the
// suite assembly, KEM key parse, and key_id derivation run once per config
// fetch instead of once per query.
func SealQueryPrepared(dnsMessage []byte, p *PreparedConfig) (*Message, *QueryContext, error) {
	sender, err := p.suite.NewSender(p.pk, []byte(infoQuery))
	if err != nil {
		return nil, nil, fmt.Errorf("hpke sender: %w", err)
	}
	enc, sealer, err := sender.Setup(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("hpke setup: %w", err)
	}
	pt := (&Plaintext{DNSMessage: dnsMessage, Padding: make([]byte, queryPaddingLen(dnsMessage))}).Marshal()
	ct, err := sealer.Seal(pt, queryAAD(p.keyID))
	if err != nil {
		return nil, nil, fmt.Errorf("seal query: %w", err)
	}
	encrypted := make([]byte, 0, len(enc)+len(ct))
	encrypted = append(encrypted, enc...)
	encrypted = append(encrypted, ct...)
	if len(encrypted) > 0xFFFF {
		return nil, nil, errors.New("sealed query exceeds the uint16 wire limit")
	}
	aead := hpke.AEAD(p.Config.AEADID)
	ctx := &QueryContext{
		kdfID:          p.Config.KDFID,
		aeadID:         p.Config.AEADID,
		nonceLen:       responseNonceLen(p.Config.AEADID),
		exporterSecret: sealer.Export([]byte(infoResponse), aead.KeySize()),
		queryPlaintext: pt,
	}
	return &Message{Type: MessageTypeQuery, KeyID: p.keyID, EncryptedMessage: encrypted}, ctx, nil
}

// OpenResponse decrypts a Target answer with the context from SealQuery and
// returns the inner DNS message (RFC 9230 §6.2 decrypt_response_body, §7).
// The response nonce arrives in the message KeyID field; padding is
// validated to be all zeros before the DNS message is returned.
func (q *QueryContext) OpenResponse(m *Message) ([]byte, error) {
	if m == nil || m.Type != MessageTypeResponse {
		return nil, errors.New("not a response message")
	}
	if len(m.KeyID) != q.nonceLen {
		return nil, fmt.Errorf("response nonce length %d, want %d", len(m.KeyID), q.nonceLen)
	}
	key, nonce, err := deriveSecrets(q.kdfID, q.aeadID, q.exporterSecret, q.queryPlaintext, m.KeyID)
	if err != nil {
		return nil, err
	}
	aead, err := openAEAD(q.aeadID, key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, m.EncryptedMessage, responseAAD(m.KeyID))
	if err != nil {
		return nil, fmt.Errorf("open response: %w", err)
	}
	p, err := ParsePlaintext(pt)
	if err != nil {
		return nil, err
	}
	return p.DNSMessage, nil
}

// OpenQuery decrypts an oblivious query under the matching target key
// (RFC 9230 §6.2 setup_query_context + decrypt_query_body, §8).  Unknown
// key_ids fail with ErrUnknownKeyID (the HTTP layer answers 401); every
// other failure is a 400.  The returned ResponseContext must be used to
// seal the answer — the query HPKE context is single-direction.
func OpenQuery(m *Message, ring *KeyRing) (*Plaintext, *ResponseContext, error) {
	if m == nil || m.Type != MessageTypeQuery {
		return nil, nil, errors.New("not a query message")
	}
	kp := ring.Lookup(m.KeyID)
	if kp == nil {
		return nil, nil, ErrUnknownKeyID
	}
	encLen := kp.scheme.PublicKeySize()
	// encrypted_message = enc || ct; the smallest AEAD tag (16) bounds ct.
	if len(m.EncryptedMessage) < encLen+16 {
		return nil, nil, errors.New("encrypted message too short")
	}
	receiver, err := kp.suite.NewReceiver(kp.sk, []byte(infoQuery))
	if err != nil {
		return nil, nil, fmt.Errorf("hpke receiver: %w", err)
	}
	opener, err := receiver.Setup(m.EncryptedMessage[:encLen])
	if err != nil {
		return nil, nil, fmt.Errorf("hpke setup: %w", err)
	}
	pt, err := opener.Open(m.EncryptedMessage[encLen:], queryAAD(m.KeyID))
	if err != nil {
		return nil, nil, fmt.Errorf("open query: %w", err)
	}
	plain, err := ParsePlaintext(pt)
	if err != nil {
		return nil, nil, err
	}
	rc := &ResponseContext{
		kdfID:          kp.cfg.KDFID,
		aeadID:         kp.cfg.AEADID,
		nonceLen:       responseNonceLen(kp.cfg.AEADID),
		exporterSecret: opener.Export([]byte(infoResponse), hpke.AEAD(kp.cfg.AEADID).KeySize()),
		queryPlaintext: pt,
	}
	return plain, rc, nil
}

// SealResponse encrypts a DNS answer for the client that sent the query
// (RFC 9230 §6.2 derive_secrets + encrypt_response_body, §8 steps 6-9).  A
// fresh random nonce (max(Nn, Nk) bytes) is carried in the response KeyID.
// The message-level padding is empty: response padding is applied one layer
// down as EDNS(0) PAD (RFC 7830 option, RFC 8467 §4.1 block sizes), the
// same choice the reference targets make.
func (rc *ResponseContext) SealResponse(dnsMessage []byte) (*Message, error) {
	nonce := make([]byte, rc.nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("response nonce: %w", err)
	}
	return rc.sealResponse(dnsMessage, nil, nonce)
}

// sealResponse is SealResponse with an explicit response nonce and padding —
// the deterministic core the cross-implementation vectors pin.
func (rc *ResponseContext) sealResponse(dnsMessage, padding, nonce []byte) (*Message, error) {
	if len(nonce) != rc.nonceLen {
		return nil, fmt.Errorf("response nonce length %d, want %d", len(nonce), rc.nonceLen)
	}
	key, aeadNonce, err := deriveSecrets(rc.kdfID, rc.aeadID, rc.exporterSecret, rc.queryPlaintext, nonce)
	if err != nil {
		return nil, err
	}
	aead, err := openAEAD(rc.aeadID, key)
	if err != nil {
		return nil, err
	}
	pt := (&Plaintext{DNSMessage: dnsMessage, Padding: padding}).Marshal()
	ct := aead.Seal(nil, aeadNonce, pt, responseAAD(nonce))
	if len(ct) > 0xFFFF {
		return nil, errors.New("sealed response exceeds the uint16 wire limit")
	}
	return &Message{Type: MessageTypeResponse, KeyID: nonce, EncryptedMessage: ct}, nil
}

// queryPaddingLen returns the zero padding length (RFC 9230 §6.1 §padding
// field) that aligns the marshaled query plaintext — the length an observer
// infers from the ciphertext — to the next RFC 8467 §4.1 128-octet block
// boundary.  An already-aligned message needs none, the same >= 0 block
// arithmetic as the EDNS(0) padding in edns/padding.go.  Client sealing path
// only; responses must stay unpadded.
func queryPaddingLen(dnsMessage []byte) int {
	return (queryPaddingBlock - (plaintextHeaderSize+len(dnsMessage))%queryPaddingBlock) % queryPaddingBlock
}

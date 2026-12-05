// Oblivious DoH message encodings (RFC 9230 §6.1): the encrypted envelope
// (ObliviousDoHMessage) and the inner plaintext (ObliviousDoHMessagePlaintext).

package odoh

import (
	"encoding/binary"
	"errors"
)

// Message is an ObliviousDoHMessage: a one-byte message type, the key_id,
// and the encrypted ObliviousDoHMessagePlaintext (RFC 9230 §6.1).
type Message struct {
	Type             uint8
	KeyID            []byte
	EncryptedMessage []byte
}

// Plaintext is an ObliviousDoHMessagePlaintext: the DNS message plus zero
// padding (RFC 9230 §6.1 — padding MUST contain all zeros).
type Plaintext struct {
	DNSMessage []byte
	Padding    []byte
}

// Marshal encodes the envelope: u8 type || u16 key_id_len || key_id ||
// u16 enc_len || encrypted_message.
func (m *Message) Marshal() []byte {
	b := make([]byte, 0, 5+len(m.KeyID)+len(m.EncryptedMessage))
	b = append(b, m.Type)
	b = binary.BigEndian.AppendUint16(b, uint16(len(m.KeyID))) //nolint:gosec // G115: parse and the seal-site guards bound both fields to uint16
	b = append(b, m.KeyID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(m.EncryptedMessage))) //nolint:gosec // G115: parse and the seal-site guards bound both fields to uint16
	return append(b, m.EncryptedMessage...)
}

// ParseMessage decodes an ObliviousDoHMessage envelope, rejecting trailing
// bytes.
func ParseMessage(b []byte) (*Message, error) {
	if len(b) < 5 {
		return nil, errors.New("odoh: message too short")
	}
	m := &Message{Type: b[0]}
	keyLen := int(binary.BigEndian.Uint16(b[1:3]))
	if len(b) < 3+keyLen+2 {
		return nil, errors.New("odoh: truncated key id")
	}
	m.KeyID = append([]byte(nil), b[3:3+keyLen]...)
	off := 3 + keyLen
	encLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if encLen == 0 || len(b) < off+encLen {
		return nil, errors.New("odoh: truncated encrypted message")
	}
	m.EncryptedMessage = append([]byte(nil), b[off:off+encLen]...)
	if len(b) != off+encLen {
		return nil, errors.New("odoh: trailing bytes after message")
	}
	return m, nil
}

// Marshal encodes the plaintext: u16 dns_len || dns || u16 pad_len || padding.
func (p *Plaintext) Marshal() []byte {
	b := make([]byte, 0, 4+len(p.DNSMessage)+len(p.Padding))
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.DNSMessage))) //nolint:gosec // G115: plaintext bodies are uint16-bounded by the RFC wire format
	b = append(b, p.DNSMessage...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(p.Padding))) //nolint:gosec // G115: plaintext bodies are uint16-bounded by the RFC wire format
	return append(b, p.Padding...)
}

// ParsePlaintext decodes an ObliviousDoHMessagePlaintext and validates the
// padding is all zeros (RFC 9230 §7/§8 — both sides MUST validate before
// use).  Trailing bytes are rejected.
func ParsePlaintext(b []byte) (*Plaintext, error) {
	if len(b) < 4 {
		return nil, errors.New("odoh: plaintext too short")
	}
	dnsLen := int(binary.BigEndian.Uint16(b))
	if dnsLen == 0 || len(b) < 2+dnsLen+2 {
		return nil, errors.New("odoh: truncated plaintext dns message")
	}
	p := &Plaintext{DNSMessage: append([]byte(nil), b[2:2+dnsLen]...)}
	off := 2 + dnsLen
	padLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if len(b) < off+padLen {
		return nil, errors.New("odoh: truncated plaintext padding")
	}
	if len(b) != off+padLen {
		return nil, errors.New("odoh: trailing bytes after plaintext")
	}
	p.Padding = b[off : off+padLen]
	for _, c := range p.Padding {
		if c != 0 {
			return nil, errors.New("odoh: non-zero padding")
		}
	}
	return p, nil
}

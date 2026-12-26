// ML-DSA-MTL (algorithm 19, MLDSA44MTLSHAKE128) delegated verifier.
//
// Wire formats and the verification procedure follow
// draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05: an RRSIG signature field is
// MTL-Type || MTL Authentication Data, where MTL-Type full (0x01) carries
// a condensed signature (the Merkle authentication path of one leaf) plus
// the signed ladder (a rung collection signed once with the underlying
// ML-DSA-44 key — the draft's one-signature-covers-many-RRsets economy).
// The DNSKEY public key is the same ML-DSA-44 encoding as
// draft-westerbaan-dnssec-mldsa; only the algorithm number differs (19).
//
// All multi-octet integers are big-endian per DNS wire convention
// (RFC 1035 §3.1.6).  The draft leaves the authentication path's textual
// order open; this implementation and its signer-side test helper pin it
// leaf-upward (sibling_hashes[0] is the leaf's sibling, the last entry is
// the rung-level sibling).

package dnssec

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"codeberg.org/miekg/dns"
)

// condensedSignature is the Merkle proof of one leaf (draft §5.1.1).
type condensedSignature struct {
	flags        uint16
	sid          []byte
	randomizer   []byte
	leafIndex    uint64
	rungLeft     uint64
	rungRight    uint64
	siblingCount uint16
	siblings     [][mtlHashLen]byte
}

// mtlRungKey is the ladder's rung lookup key — the covered index pair.
type mtlRungKey struct {
	left, right uint64
}

// signedLadder is the ladder collection plus the underlying ML-DSA-44
// signature over its signed portion (draft §5.1.2).
type signedLadder struct {
	sid           []byte
	signedPortion []byte // flags | sid | rung_count | rungs — what the signature covers
	rungs         map[mtlRungKey]*mtlRung
	signature     []byte
}

// mtlRung is one ladder rung covering the leaf range [left, right].
type mtlRung struct {
	left, right uint64
	hash        [mtlHashLen]byte
}

// algMTLMLDSA44 is DNSSEC algorithm 19 — ML-DSA-44-MTL-SHAKE-128
// (draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05, IANA "MTLMLDSA44").
const algMTLMLDSA44 uint8 = 19

// MTL wire constants (draft §4, §5.1).
const (
	mtlTypeFull      byte = 0x01 // the only defined MTL-Type (draft §4)
	mtlSidLen             = 32   // series identifier, draft §5.1.1
	mtlRandomizerLen      = 16   // leaf randomizer, draft §5.1.1
	mtlHashLen            = 16   // sibling and rung hash values (cSHAKE128, 128 bits)
	mtlRungLen            = 8*2 + mtlHashLen
	mtlFlagsLen           = 2
)

// MTL cSHAKE customization strings (draft §5.2: MUST be "MTLLEAF"/"MTLINT").
var (
	mtlCustLeaf = []byte("MTLLEAF")
	mtlCustInt  = []byte("MTLINT")
)

// MTL parse/structure errors — surfaced as a failed verification; the EDE
// classification happens upstream of this layer.
var (
	errMTLShort     = errors.New("mtl: authentication data shorter than the declared structure")
	errMTLType      = errors.New("mtl: MTL-Type is not full (0x01)")
	errMTLFlags     = errors.New("mtl: flags field is nonzero (draft reserves 0x0000)")
	errMTLSID       = errors.New("mtl: condensed-signature SID differs from the ladder SID")
	errMTLRung      = errors.New("mtl: target rung not found in the ladder")
	errMTLLeafRange = errors.New("mtl: leaf index outside the target rung")
	errMTLWidth     = errors.New("mtl: target rung width is not a power of two (binary rung strategy)")
	errMTLSibCount  = errors.New("mtl: sibling hash count does not match the rung depth")
	errMTLKey       = errors.New("mtl: DNSKEY is not an ML-DSA-44 key")
)

// verifyMTLMLDSA44 verifies one ML-DSA-MTL RRSIG signature field (sig)
// against the DNSKEY public key (k) for the RRset's signed data (message —
// the RFC 4034 §3.1.8.1 bytes the fork assembles; this is the leaf node's
// msg input per draft §5.2).  Implements the draft Appendix C order:
// hash checks first, the expensive ML-DSA ladder verification last.
func verifyMTLMLDSA44(k *dns.DNSKEY, message, sig []byte) bool {
	return verifyMTLMLDSA44E(k, message, sig) == nil
}

// verifyMTLMLDSA44E is verifyMTLMLDSA44 with the concrete failure sentinel —
// the negative test matrix pins each rejection to its exact error.
func verifyMTLMLDSA44E(k *dns.DNSKEY, message, sig []byte) error {
	pubkey, err := mldsaKey(k)
	if err != nil {
		return err
	}
	condensed, ladder, err := parseMTL(sig)
	if err != nil {
		return err
	}
	if !bytes.Equal(condensed.sid, ladder.sid) {
		return errMTLSID
	}
	rung, ok := ladder.rungs[mtlRungKey{condensed.rungLeft, condensed.rungRight}]
	if !ok {
		return errMTLRung
	}
	width := condensed.rungRight - condensed.rungLeft + 1
	if width < 1 || width&(width-1) != 0 {
		return errMTLWidth // binary rung strategy §1.3 — perfect trees
	}
	if int(condensed.siblingCount) != log2Uint64(width) {
		return errMTLSibCount
	}
	if condensed.leafIndex < condensed.rungLeft || condensed.leafIndex > condensed.rungRight {
		return errMTLLeafRange
	}
	h := leafHash(condensed.sid, condensed.randomizer, condensed.leafIndex, message)
	if !climbToRung(condensed.sid, condensed.leafIndex, condensed.rungLeft, condensed.rungRight, condensed.siblings, &h) {
		return errMTLRung // the path did not land on the target rung
	}
	if !bytes.Equal(h[:], rung.hash[:]) {
		return errMTLRung
	}
	// Draft §5.1.2: the underlying signature signs FLAGS | SID | RUNG_COUNT
	// | RUNG_DATA — everything before the sig_len field.
	if err := mldsa.Verify(pubkey, ladder.signedPortion, ladder.signature, nil); err != nil {
		return err
	}
	return nil
}

// parseMTL splits an RRSIG signature field into the condensed signature and
// the signed ladder.  Every read is bounds-checked and both structures must
// be consumed exactly — trailing bytes are a malformed blob, not padding.
func parseMTL(sig []byte) (*condensedSignature, *signedLadder, error) {
	if len(sig) < 1+mtlFlagsLen {
		return nil, nil, errMTLShort
	}
	if sig[0] != mtlTypeFull {
		return nil, nil, errMTLType
	}
	condensed, rest, err := parseCondensed(sig[1:])
	if err != nil {
		return nil, nil, err
	}
	ladder, err := parseLadder(rest)
	if err != nil {
		return nil, nil, err
	}
	return condensed, ladder, nil
}

// parseCondensed decodes the draft §5.1.1 structure; the remaining bytes
// are the signed ladder.
func parseCondensed(b []byte) (*condensedSignature, []byte, error) {
	need := mtlFlagsLen + mtlSidLen + mtlRandomizerLen + 8*3 + 2
	if len(b) < need {
		return nil, nil, errMTLShort
	}
	c := &condensedSignature{
		flags:        binary.BigEndian.Uint16(b),
		sid:          b[mtlFlagsLen : mtlFlagsLen+mtlSidLen],
		randomizer:   b[mtlFlagsLen+mtlSidLen : mtlFlagsLen+mtlSidLen+mtlRandomizerLen],
		leafIndex:    binary.BigEndian.Uint64(b[mtlFlagsLen+mtlSidLen+mtlRandomizerLen:]),
		rungLeft:     binary.BigEndian.Uint64(b[mtlFlagsLen+mtlSidLen+mtlRandomizerLen+8:]),
		rungRight:    binary.BigEndian.Uint64(b[mtlFlagsLen+mtlSidLen+mtlRandomizerLen+16:]),
		siblingCount: binary.BigEndian.Uint16(b[need-2:]),
	}
	if c.flags != 0 {
		return nil, nil, errMTLFlags
	}
	p := b[need:]
	total := int(c.siblingCount) * mtlHashLen
	if len(p) < total {
		return nil, nil, errMTLShort
	}
	c.siblings = make([][mtlHashLen]byte, c.siblingCount)
	for i := range c.siblings {
		copy(c.siblings[i][:], p[i*mtlHashLen:(i+1)*mtlHashLen])
	}
	return c, p[total:], nil
}

// parseLadder decodes the draft §5.1.2 structure; the whole input must be
// consumed exactly.
func parseLadder(b []byte) (*signedLadder, error) {
	head := mtlFlagsLen + mtlSidLen + 2
	if len(b) < head+4 {
		return nil, errMTLShort
	}
	if binary.BigEndian.Uint16(b) != 0 {
		return nil, errMTLFlags
	}
	l := &signedLadder{
		sid:   b[mtlFlagsLen : mtlFlagsLen+mtlSidLen],
		rungs: make(map[mtlRungKey]*mtlRung),
	}
	count := int(binary.BigEndian.Uint16(b[mtlFlagsLen+mtlSidLen:]))
	p := b[head:]
	rungsEnd := count * mtlRungLen
	if count < 1 || len(p) < rungsEnd+4 {
		return nil, errMTLShort
	}
	l.signedPortion = b[:head+rungsEnd]
	prevRight := uint64(0)
	for i := range count {
		off := i * mtlRungLen
		r := &mtlRung{
			left:  binary.BigEndian.Uint64(p[off:]),
			right: binary.BigEndian.Uint64(p[off+8:]),
		}
		copy(r.hash[:], p[off+16:off+mtlRungLen])
		if r.right < r.left || (i > 0 && r.left <= prevRight) {
			return nil, errMTLRung // rungs partition the leaf space, ascending
		}
		prevRight = r.right
		l.rungs[mtlRungKey{r.left, r.right}] = r
	}
	sigLen := int(binary.BigEndian.Uint32(p[rungsEnd:]))
	p = p[rungsEnd+4:]
	if sigLen < 1 || len(p) != sigLen {
		return nil, errMTLShort
	}
	l.signature = p
	return l, nil
}

// leafHash computes H_leaf = cSHAKE128(SID | randomizer | leaf_index |
// len(ctx_msg) | ctx_msg | msg, 128 bits, "MTLLEAF") — draft §5.2.  The
// context string is reserved (0x00 length) in this draft.
func leafHash(sid, randomizer []byte, leafIndex uint64, message []byte) [mtlHashLen]byte {
	h := sha3.NewCSHAKE128(nil, mtlCustLeaf)
	var idx [8]byte
	binary.BigEndian.PutUint64(idx[:], leafIndex)
	_, _ = h.Write(sid) // sha3 sponge Write never returns an error
	_, _ = h.Write(randomizer)
	_, _ = h.Write(idx[:])
	_, _ = h.Write([]byte{0x00}) // len(ctx_msg): reserved, draft §5.2
	_, _ = h.Write(message)
	var out [mtlHashLen]byte
	_, _ = h.Read(out[:]) // sha3 sponge Read never returns an error
	return out
}

// internalHash computes H_int = cSHAKE128(SID | left_index | right_index |
// hash_left | hash_right, 128 bits, "MTLINT") — draft §5.2.
func internalHash(sid []byte, left, right uint64, hashLeft, hashRight [mtlHashLen]byte) [mtlHashLen]byte {
	h := sha3.NewCSHAKE128(nil, mtlCustInt)
	var l8, r8 [8]byte
	binary.BigEndian.PutUint64(l8[:], left)
	binary.BigEndian.PutUint64(r8[:], right)
	_, _ = h.Write(sid)
	_, _ = h.Write(l8[:])
	_, _ = h.Write(r8[:])
	_, _ = h.Write(hashLeft[:])
	_, _ = h.Write(hashRight[:])
	var out [mtlHashLen]byte
	_, _ = h.Read(out[:]) // sha3 sponge Read never returns an error
	return out
}

// climbToRung walks the authentication path from the leaf's hash up to the
// target rung.  The sibling list is ordered leaf-upward (see the file
// comment); sibling `level` combines the current node with its sibling at
// that level, where the side is decided by bit `level` of the rung-relative
// leaf index (the rungs are perfect binary trees — binary rung strategy
// §1.3).  Returns true when the walk ends exactly on the target rung.
func climbToRung(sid []byte, leafIndex, rungLeft, rungRight uint64, siblings [][mtlHashLen]byte, h *[mtlHashLen]byte) bool {
	nodeLeft, nodeRight := leafIndex, leafIndex
	for level := range siblings {
		levelWidth := uint64(1) << uint(level)
		rel := nodeLeft - rungLeft
		// The parent doubles the current range, aligned down to the parent
		// boundary (rungLeft is aligned to the rung's power-of-two width,
		// so the arithmetic stays within the rung at every level).
		parentLeft := rungLeft + rel&^(levelWidth*2-1)
		parentRight := parentLeft + levelWidth*2 - 1
		if rel&levelWidth != 0 {
			*h = internalHash(sid, parentLeft, parentRight, siblings[level], *h)
		} else {
			*h = internalHash(sid, parentLeft, parentRight, *h, siblings[level])
		}
		nodeLeft, nodeRight = parentLeft, parentRight
	}
	return nodeLeft == rungLeft && nodeRight == rungRight
}

// mldsaKey parses the DNSKEY's ML-DSA-44 public key — the westerbaan
// encoding (raw wire bytes, base64 in the RR).
func mldsaKey(k *dns.DNSKEY) (*mldsa.PublicKey, error) {
	keybuf, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(keybuf) != mldsa.MLDSA44().PublicKeySize() {
		return nil, errMTLKey
	}
	return mldsa.NewPublicKey(mldsa.MLDSA44(), keybuf)
}

// log2Uint64 returns the base-2 logarithm of a positive power of two.
func log2Uint64(v uint64) int {
	n := 0
	for v > 1 {
		v >>= 1
		n++
	}
	return n
}

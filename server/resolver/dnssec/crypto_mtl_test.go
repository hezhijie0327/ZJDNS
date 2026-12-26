package dnssec

// ML-DSA-MTL (algorithm 19) tests: a signer-side helper implementing the
// draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 Appendix B steps (the mirror of
// the verifier in algo_mtl.go), a positive/negative matrix over the wire
// structures, and the full VerifyRRset pipeline through the fork's
// VerifyFunc routing.

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// mtlOneShotSigner adapts the MTL blob construction to crypto.Signer: the
// fork's RRSIG.Sign calls Sign(rand, signdata, hash) for algorithms it does
// not hash natively — the returned blob is the full MTL authentication data
// for a 1-leaf node set whose leaf message IS that signdata.
type mtlOneShotSigner struct {
	sk *mldsa.PrivateKey
}

// mtlTestTree is the test signer's node set: leaf hashes, the binary-rung-
// strategy ladder over them, and the ML-DSA-44 key (draft Appendix B).
type mtlTestTree struct {
	sid     []byte
	sk      *mldsa.PrivateKey
	leaves  [][mtlHashLen]byte
	rungs   []*mtlRung
	authmap map[uint64][][mtlHashLen]byte // leaf index → leaf-upward path
}

// newMTLTestTree builds the node set for msgs (leaf index i = msgs[i]) and
// the ladder under the binary rung strategy (draft §1.3): each rung is the
// apex of the largest perfect binary tree of the remaining leaves, left to
// right.
func newMTLTestTree(t *testing.T, msgs [][]byte) *mtlTestTree {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	tr := &mtlTestTree{sk: sk, sid: make([]byte, mtlSidLen)}
	if _, err := rand.Read(tr.sid); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	for i, msg := range msgs {
		// Randomizers are test-deterministic; the draft requires an RBG for
		// real signers (§5.1.1) but the value plays no interoperability role
		// beyond riding the wire into the leaf hash.
		rnd := make([]byte, mtlRandomizerLen)
		binary.BigEndian.PutUint16(rnd, uint16(i))                           //nolint:gosec // G115: test index
		tr.leaves = append(tr.leaves, leafHash(tr.sid, rnd, uint64(i), msg)) //nolint:gosec // G115: test index
	}

	l, remaining := uint64(0), len(msgs)
	for remaining > 0 {
		w := uint64(1)
		for w*2 <= uint64(remaining) {
			w *= 2
		}
		root := tr.nodeHash(l, l+w-1)
		tr.rungs = append(tr.rungs, &mtlRung{left: l, right: l + w - 1, hash: root})
		l += w
		remaining -= int(w) //nolint:gosec // G115: test width
	}

	tr.authmap = make(map[uint64][][mtlHashLen]byte)
	for i := range msgs {
		tr.authmap[uint64(i)] = tr.path(uint64(i)) //nolint:gosec // G115: test index
	}
	return tr
}

// nodeHash computes the node covering [l, r] of the current tree: a leaf
// hash at l==r, otherwise H_int over the two children (draft §5.2).
func (tr *mtlTestTree) nodeHash(l, r uint64) [mtlHashLen]byte {
	if l == r {
		return tr.leaves[l]
	}
	w := r - l + 1
	half := w / 2
	left := tr.nodeHash(l, l+half-1)
	right := tr.nodeHash(l+half, r)
	return internalHash(tr.sid, l, r, left, right)
}

// path returns the leaf-upward authentication path of leaf i relative to
// its rung (draft Appendix C step 2's path, in the order the verifier's
// climbToRung consumes it).
func (tr *mtlTestTree) path(i uint64) [][mtlHashLen]byte {
	var rung *mtlRung
	for _, r := range tr.rungs {
		if i >= r.left && i <= r.right {
			rung = r
			break
		}
	}
	width := rung.right - rung.left + 1
	depth := log2Uint64(width)
	var out [][mtlHashLen]byte
	for level := range depth {
		levelWidth := uint64(1) << uint(level)
		rel := i - rung.left
		parentLeft := rung.left + (rel & ^(levelWidth*2 - 1))
		var sibL uint64
		if rel&levelWidth != 0 {
			sibL = parentLeft // current node is the right child
		} else {
			sibL = parentLeft + levelWidth // current node is the left child
		}
		out = append(out, tr.nodeHash(sibL, sibL+levelWidth-1))
	}
	return out
}

// blob assembles the RRSIG signature field for leaf i (draft §5.1):
// MTL-Type full || condensed signature || signed ladder.
func (tr *mtlTestTree) blob(i uint64) []byte {
	var rung *mtlRung
	for _, r := range tr.rungs {
		if i >= r.left && i <= r.right {
			rung = r
			break
		}
	}
	var rnd [mtlRandomizerLen]byte
	binary.BigEndian.PutUint16(rnd[:], uint16(i)) //nolint:gosec // G115: test index

	condensed := make([]byte, 0, 2+mtlSidLen+mtlRandomizerLen+8*3+2+len(tr.authmap[i])*mtlHashLen)
	condensed = append(condensed, 0, 0) // flags 0x0000
	condensed = append(condensed, tr.sid...)
	condensed = append(condensed, rnd[:]...)
	condensed = binary.BigEndian.AppendUint64(condensed, i)
	condensed = binary.BigEndian.AppendUint64(condensed, rung.left)
	condensed = binary.BigEndian.AppendUint64(condensed, rung.right)
	condensed = binary.BigEndian.AppendUint16(condensed, uint16(len(tr.authmap[i]))) //nolint:gosec // G115: test path length
	for _, s := range tr.authmap[i] {
		condensed = append(condensed, s[:]...)
	}

	// Signed ladder: flags | SID | rung_count | rungs, signed by the
	// underlying ML-DSA-44 key (draft §5.1.2).
	signedPortion := make([]byte, 0, 2+mtlSidLen+2+len(tr.rungs)*mtlRungLen)
	signedPortion = append(signedPortion, 0, 0)
	signedPortion = append(signedPortion, tr.sid...)
	signedPortion = binary.BigEndian.AppendUint16(signedPortion, uint16(len(tr.rungs))) //nolint:gosec // G115: test rung count
	for _, r := range tr.rungs {
		signedPortion = binary.BigEndian.AppendUint64(signedPortion, r.left)
		signedPortion = binary.BigEndian.AppendUint64(signedPortion, r.right)
		signedPortion = append(signedPortion, r.hash[:]...)
	}
	sig, err := tr.sk.Sign(nil, signedPortion, nil)
	if err != nil {
		return nil
	}

	blob := []byte{mtlTypeFull}
	blob = append(blob, condensed...)
	blob = append(blob, signedPortion...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(sig))) //nolint:gosec // G115: test signature length
	blob = append(blob, sig...)
	return blob
}

// key builds the alg-19 DNSKEY for the tree's public key.
func (tr *mtlTestTree) key(t *testing.T, zone string) *dns.DNSKEY {
	t.Helper()
	pub, ok := tr.sk.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("Public() = %T, want *mldsa.PublicKey", tr.sk.Public())
	}
	return &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: dns.FlagZONE, Protocol: 3, Algorithm: algMTLMLDSA44,
		PublicKey: base64.StdEncoding.EncodeToString(pub.Bytes()),
	}
}

// TestVerifyMTLMLDSA44_SingleMessage: one leaf → one rung (0,0), empty
// authentication path — the draft's minimal shape.
func TestVerifyMTLMLDSA44_SingleMessage(t *testing.T) {
	tr := newMTLTestTree(t, [][]byte{[]byte("the rrset signed data")})
	k := tr.key(t, "mtl.example.com")
	if !verifyMTLMLDSA44(k, []byte("the rrset signed data"), tr.blob(0)) {
		t.Fatal("single-message MTL signature should verify")
	}
	if verifyMTLMLDSA44(k, []byte("different rrset data"), tr.blob(0)) {
		t.Fatal("MTL signature over different data should fail")
	}
}

// TestVerifyMTLMLDSA44_MultiRung: six leaves → binary rung strategy gives
// rungs [0,3] (width 4, path depth 2) and [4,5] (width 2, path depth 1);
// covers both sides of the climbing path and rung selection.
func TestVerifyMTLMLDSA44_MultiRung(t *testing.T) {
	msgs := [][]byte{
		[]byte("msg 0"), []byte("msg 1"), []byte("msg 2"), []byte("msg 3"),
		[]byte("msg 4"), []byte("msg 5"),
	}
	tr := newMTLTestTree(t, msgs)
	k := tr.key(t, "mtl.example.com")
	for i := range msgs {
		if !verifyMTLMLDSA44(k, msgs[i], tr.blob(uint64(i))) { //nolint:gosec // G115: test index
			t.Fatalf("leaf %d should verify", i)
		}
	}
	// Cross-leaf: leaf 3's blob must not validate leaf 4's data.
	if verifyMTLMLDSA44(k, msgs[4], tr.blob(3)) {
		t.Fatal("leaf 3 blob must not verify leaf 4 data")
	}
}

// TestVerifyMTLMLDSA44_Negative: the malformed-blob matrix — every
// structural rejection path in parseMTL/climb/verify.
func TestVerifyMTLMLDSA44_Negative(t *testing.T) {
	msgs := [][]byte{[]byte("m0"), []byte("m1"), []byte("m2"), []byte("m3")}
	tr := newMTLTestTree(t, msgs)
	k := tr.key(t, "mtl.example.com")
	good := tr.blob(2)
	if !verifyMTLMLDSA44(k, msgs[2], good) {
		t.Fatal("setup: blob(2) should verify")
	}
	corruptErr := func(mutate func(b []byte) []byte) error {
		return verifyMTLMLDSA44E(k, msgs[2], mutate(append([]byte(nil), good...)))
	}
	cases := []struct {
		name   string
		mutate func(b []byte) []byte
		want   error
	}{
		{"truncated header", func(b []byte) []byte { return b[:4] }, errMTLShort},
		{"mtl-type not full", func(b []byte) []byte { b[0] = 0x00; return b }, errMTLType},
		{"trailing garbage", func(b []byte) []byte { return append(b, 0xAA) }, errMTLShort},
		{"condensed flags nonzero", func(b []byte) []byte { b[1] = 0x80; return b }, errMTLFlags},
		{"sibling count overdeclared", func(b []byte) []byte { b[75]++; return b }, errMTLShort},
		{"sibling hash corrupted", func(b []byte) []byte { b[80] ^= 0xFF; return b }, errMTLRung},
		{"leaf index outside rung", func(b []byte) []byte { b[55] = 0xFF; return b }, errMTLLeafRange},
		{"rung left index corrupted", func(b []byte) []byte { b[63] = 0xFF; return b }, errMTLRung},
		{"condensed SID corrupted", func(b []byte) []byte { b[3] ^= 0xFF; return b }, errMTLSID},
		{"ladder SID corrupted", func(b []byte) []byte { b[111] ^= 0xFF; return b }, errMTLSID},
		{"ladder flags nonzero", func(b []byte) []byte { b[109] = 0x80; return b }, errMTLFlags},
		{"rung hash corrupted", func(b []byte) []byte { b[160] ^= 0xFF; return b }, errMTLRung},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := corruptErr(tc.mutate); !errors.Is(got, tc.want) {
				t.Fatalf("%s: error = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	// Corrupting the underlying ML-DSA signature (inside the 2420-octet
	// field) fails at the cryptographic check with the library's own error.
	sigCorrupt := append([]byte(nil), good...)
	sigCorrupt[300] ^= 0xFF
	if verifyMTLMLDSA44(k, msgs[2], sigCorrupt) {
		t.Fatal("corrupted ladder signature should fail verification")
	}
}

// TestVerifyRRset_MLDSA44MTL: the full pipeline — fork RRSIG.Sign routes
// algorithm 19 to our Signer wrapper (which signs the leaf the fork's
// signdata corresponds to), VerifyRRset reaches verifyDelegated, and the
// RFC 6975 DAU list picks 19 up from the predicates.
func TestVerifyRRset_MLDSA44MTL(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "mtl.test.example.com"

	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: dns.FlagSEP | dns.FlagZONE, Protocol: 3, Algorithm: algMTLMLDSA44,
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	pub, ok := priv.Public().(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("Public() = %T, want *mldsa.PublicKey", priv.Public())
	}
	dnskey.PublicKey = base64.StdEncoding.EncodeToString(pub.Bytes())

	// The Signer signs one message per call: a 1-leaf node set, leaf 0,
	// rung (0,0) — the fork hands us the signdata the leaf covers.
	signer := &mtlOneShotSigner{sk: priv}
	rrset := []dns.RR{aRec(zone, "192.0.2.1")}
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Algorithm: algMTLMLDSA44,
		Labels:     uint8(dnsutil.Labels(zone)), //nolint:gosec // G115: DNS label count fits uint8
		OrigTTL:    300,
		Expiration: uint32(time.Now().Add(365 * 24 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp; RFC 1982 window needs <2^31 from now
		Inception:  uint32(time.Now().Add(-1 * time.Hour).Unix()),       //nolint:gosec // G115: DNSSEC timestamp
		KeyTag:     dnskey.KeyTag(),
		SignerName: dnsutil.Fqdn(zone),
	}
	if err := rrsig.Sign(signer, rrset, &dns.SignOption{}); err != nil {
		t.Fatalf("RRSIG.Sign with MTL signer: %v", err)
	}

	if err := cv.VerifyRRset(rrset, rrsig, dnskey); err != nil {
		t.Errorf("valid ML-DSA-MTL signature should pass: %v", err)
	}
	tampered := []dns.RR{aRec(zone, "192.0.2.2")}
	if err := cv.VerifyRRset(tampered, rrsig, dnskey); err == nil {
		t.Error("ML-DSA-MTL signature over a tampered rrset should fail")
	}

	dauOK := false
	for _, a := range SupportedAlgorithms.DAU {
		if a == algMTLMLDSA44 {
			dauOK = true
		}
	}
	if !dauOK {
		t.Error("RFC 6975 DAU list must include algorithm 19 (predicate-derived)")
	}
}

func (m *mtlOneShotSigner) Public() crypto.PublicKey { return m.sk.Public() }

func (m *mtlOneShotSigner) Sign(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	var sid [mtlSidLen]byte
	rnd := make([]byte, mtlRandomizerLen) // test zero randomizer; verification-relevant only through the leaf hash
	leaf := leafHash(sid[:], rnd, 0, message)
	signedPortion := []byte{0, 0}
	signedPortion = append(signedPortion, sid[:]...)
	signedPortion = binary.BigEndian.AppendUint16(signedPortion, 1)
	signedPortion = binary.BigEndian.AppendUint64(signedPortion, 0)
	signedPortion = binary.BigEndian.AppendUint64(signedPortion, 0)
	signedPortion = append(signedPortion, leaf[:]...)
	sig, err := m.sk.Sign(nil, signedPortion, nil)
	if err != nil {
		return nil, err
	}
	blob := []byte{mtlTypeFull}
	condensed := []byte{0, 0}
	condensed = append(condensed, sid[:]...)
	condensed = append(condensed, rnd...)
	condensed = binary.BigEndian.AppendUint64(condensed, 0) // leaf index 0
	condensed = binary.BigEndian.AppendUint64(condensed, 0) // rung left
	condensed = binary.BigEndian.AppendUint64(condensed, 0) // rung right
	condensed = binary.BigEndian.AppendUint16(condensed, 0) // no siblings
	blob = append(blob, condensed...)
	blob = append(blob, signedPortion...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(sig))) //nolint:gosec // G115: test signature length
	blob = append(blob, sig...)
	return blob, nil
}

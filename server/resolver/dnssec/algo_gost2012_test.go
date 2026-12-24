package dnssec

// ECC-GOST12 (RFC 9558): GOST R 34.10-2012 signatures over the GOST R
// 34.11-2012 digest. RFC 9558 publishes a closed example with the private
// key and the nonce k disclosed, so the delegation is pinned against the RFC
// authors' own signer, not only against a round trip through the library.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"github.com/tarantool/go-gostcrypto/gost3410sign"
)

// RFC 9558 §2.2, §3.1 and §4.1.
const (
	rfc9558ZSKPublicKey = "XGiiHlKUJd5fSeAK5O3L4tUNCPxs4pGqum6wKbqjdkquIQ8nOXrilXZ9HcY8b2AETkWrtWHfwvJD4twPPJFQSA=="
	rfc9558MXSignature  = "EuLO0Qpn6zT1pzj9T2H5AWjcgzfmjNiK/vj811bExa0VHMOVD9ma8rpf0B+D+V4Q0CWu1Ayzu+H/SyndnOWGxw=="
	rfc9558KSKPublicKey = "p8Req8DLJOfPymO5vExuK4gCcihF5N1YL7veCJ47av+wh/qs9yJpD064k02rYUHfWnr7IjvJlbn3Z0sTZe9GRQ=="
	rfc9558KSKDSDigest  = "6033725b0ccfc05d1e9d844d49c6cf890b13d5eac9439189947d5db6c8d1c1ec"

	// rfc9558ZSKPrivateKey is the §2.2 PrivateKeyInfo; its last 32 octets
	// are the little-endian signature key.
	rfc9558ZSKPrivateKey = "MD4CAQAwFwYIKoUDBwEBAQEwCwYJKoUDBwECAQEBBCD/Mw9o6R5lQHJ13jz0W+C1tdsS4W7RJn04rk9MGJq3Hg=="
	// rfc9558Nonce is the k §3.1 discloses so its example can be reproduced.
	// The RFC prints it as an integer without a leading zero — 63 hex digits.
	rfc9558Nonce = "08bbd0ce7caf3fc1c2503df30d13ed5db75eec44060fa22fb7e29628407c1e34"
)

// rfc9558DNSKEY builds the §2.2 zone key or the §4.1 key-signing key.
func rfc9558DNSKEY(flags uint16, publicKey string) *dns.DNSKEY {
	return &dns.DNSKEY{
		Hdr:       dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECCGOST12,
		PublicKey: publicKey,
	}
}

// rfc9558MX builds the §3.1 MX RRset and its RRSIG.
func rfc9558MXRRset() ([]dns.RR, *dns.RRSIG) {
	rrset := []dns.RR{&dns.MX{
		Hdr:        dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 600},
		Preference: 10,
		Mx:         "mail.example.",
	}}
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "example.", Class: dns.ClassINET, TTL: 600},
		TypeCovered: dns.TypeMX,
		Algorithm:   dns.ECCGOST12,
		Labels:      1,
		OrigTTL:     600,
		Expiration:  uint32(time.Date(2022, time.November, 3, 12, 32, 30, 0, time.UTC).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Date(2022, time.October, 6, 12, 32, 30, 0, time.UTC).Unix()),  //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      47355,
		SignerName:  "example.",
		Signature:   rfc9558MXSignature,
	}
	return rrset, rrsig
}

// gost2012GenKey generates an ECC-GOST12 key pair for zone and returns the
// DNSKEY with the little-endian private key.
func gost2012GenKey(t *testing.T, zone string, flags uint16) (key *dns.DNSKEY, prv []byte) {
	t.Helper()
	prv = make([]byte, gost2012PublicKeyLen/2)
	if _, err := rand.Read(prv); err != nil {
		t.Fatalf("generate GOST 2012 key: %v", err)
	}
	return &dns.DNSKEY{
		Hdr:       dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ECCGOST12,
		PublicKey: base64.StdEncoding.EncodeToString(gost3410sign.PublicKeyRaw(gost2012Curve, prv)),
	}, prv
}

// gost2012Sign signs message with prv under a fresh nonce, through the
// library's signer and the same digest reading the production verifier uses.
func gost2012Sign(t *testing.T, prv, message []byte) []byte {
	t.Helper()
	digest := gost2012Digest(message)
	for range 8 { // r == 0 or s == 0 is a 2^-256 event per attempt
		nonce := make([]byte, gost2012SignatureLen/2)
		if _, err := rand.Read(nonce); err != nil {
			t.Fatalf("generate GOST 2012 nonce: %v", err)
		}
		if sig := gost3410sign.SignDigest(gost2012Curve, prv, digest, nonce); sig != nil {
			return sig
		}
	}
	t.Fatal("GOST 2012 signer rejected every nonce")
	return nil
}

// gost2012SignRRset builds the RRSIG over rrset under key and signs it. The
// signed data is what miekg/dns hands the production verifier.
func gost2012SignRRset(t *testing.T, prv []byte, key *dns.DNSKEY, rrset []dns.RR) *dns.RRSIG {
	t.Helper()
	first := rrset[0]
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
	rrsig := &dns.RRSIG{
		Hdr:         dns.Header{Name: first.Header().Name, Class: dns.ClassINET, TTL: first.Header().TTL},
		TypeCovered: dns.RRToType(first),
		Algorithm:   dns.ECCGOST12,
		Labels:      uint8(countLabels(first.Header().Name)), //nolint:gosec // G115: DNS label count fits in uint8
		OrigTTL:     first.Header().TTL,
		Expiration:  now + 3600,
		Inception:   now - 3600,
		KeyTag:      key.KeyTag(),
		SignerName:  key.Header().Name,
		Signature:   base64.StdEncoding.EncodeToString(make([]byte, gost2012SignatureLen)),
	}
	rrsig.Signature = base64.StdEncoding.EncodeToString(gost2012Sign(t, prv, captureSignedData(t, rrsig, key, rrset)))
	return rrsig
}

// TestStreebog256RFC6986Vectors pins the digest behind both new paths — the
// DS digest and the RRSIG hash — to the RFC 6986 §10 examples: M1 (63
// octets, one padded block) and M2 (72 octets, a full block plus a padded
// tail). RFC 6986 prints its message and digest in the byte order opposite
// to the one implementations use, so the printed pair matches only after the
// message is reversed going in and the digest coming back out. A DS digest is
// the unreversed output — RFC 9558 §4.1 pins that.
func TestStreebog256RFC6986Vectors(t *testing.T) {
	for _, tt := range []struct{ name, message, digest string }{
		{
			"M1 one padded block",
			"323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130",
			"00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
		},
		{
			"M2 full block plus padded tail",
			"fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1",
			"508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			message, err := hex.DecodeString(tt.message)
			if err != nil {
				t.Fatal(err)
			}
			slices.Reverse(message)
			if got := hex.EncodeToString(gost2012Digest(message)); got != tt.digest {
				t.Errorf("Streebog-256 = %s, want %s (RFC 6986 §10)", got, tt.digest)
			}
		})
	}
}

// TestVerifyRRsetGOST2012RFC9558Vector drives the §3.1 MX example through the
// production crypto path. The validity window (2022) has lapsed, so
// VerifyRRset would reject it before the crypto — rrsig.Verify is the same
// call VerifyRRset makes after its date checks.
func TestVerifyRRsetGOST2012RFC9558Vector(t *testing.T) {
	zsk := rfc9558DNSKEY(dns.FlagZONE, rfc9558ZSKPublicKey)
	if tag := zsk.KeyTag(); tag != 47355 {
		t.Fatalf("zone key tag = %d, want 47355 (RFC 9558 §2.2)", tag)
	}
	rrset, rrsig := rfc9558MXRRset()
	if err := rrsig.Verify(zsk, rrset, &dns.SignOption{VerifyFunc: verifyDelegated}); err != nil {
		t.Fatalf("RFC 9558 §3.1 ECC-GOST12 vector rejected: %v", err)
	}

	sig, err := base64.StdEncoding.DecodeString(rrsig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sig[10] ^= 0xFF
	rrsig.Signature = base64.StdEncoding.EncodeToString(sig)
	if err := rrsig.Verify(zsk, rrset, &dns.SignOption{VerifyFunc: verifyDelegated}); err == nil {
		t.Fatal("tampered ECC-GOST12 signature accepted")
	}
}

// TestGOST2012SignerMatchesRFC9558Example derives the §2.2 DNSKEY and the
// §3.1 signature from the disclosed private key and nonce with the library's
// signer. That is what licenses the wire layout verifyGOST2012 assumes —
// "s | r", big-endian within each half: RFC 7091 §6.1 step 6 writes the
// signature as "R | S", but the RFC 9558 example's bytes run the other way
// round, and it is the example signers follow.
func TestGOST2012SignerMatchesRFC9558Example(t *testing.T) {
	der, err := base64.StdEncoding.DecodeString(rfc9558ZSKPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	prv := der[len(der)-gost2012PublicKeyLen/2:]
	if pub := base64.StdEncoding.EncodeToString(gost3410sign.PublicKeyRaw(gost2012Curve, prv)); pub != rfc9558ZSKPublicKey {
		t.Fatalf("public key derived from the §2.2 private key = %s, want the §2.2 DNSKEY key %s", pub, rfc9558ZSKPublicKey)
	}

	zsk := rfc9558DNSKEY(dns.FlagZONE, rfc9558ZSKPublicKey)
	rrset, rrsig := rfc9558MXRRset()
	nonce, err := hex.DecodeString(rfc9558Nonce)
	if err != nil {
		t.Fatal(err)
	}
	digest := gost2012Digest(captureSignedData(t, rrsig, zsk, rrset))
	sig := gost3410sign.SignDigest(gost2012Curve, prv, digest, nonce)
	if sig == nil {
		t.Fatal("signer rejected the RFC 9558 nonce")
	}
	if got := base64.StdEncoding.EncodeToString(sig); got != rfc9558MXSignature {
		t.Fatalf("signature rebuilt from the §3.1 private key and k = %s, want the §3.1 RRSIG signature %s", got, rfc9558MXSignature)
	}
}

// TestComputeDSGOST2012RFC9558Vector pins digest type 5 to the §4.1 example
// and drives it through the delegation match — a wrong digest is a mismatch,
// not the unsupported-digest skip.
func TestComputeDSGOST2012RFC9558Vector(t *testing.T) {
	ksk := rfc9558DNSKEY(dns.FlagSEP|dns.FlagZONE, rfc9558KSKPublicKey)
	if tag := ksk.KeyTag(); tag != 29468 {
		t.Fatalf("key-signing key tag = %d, want 29468 (RFC 9558 §4.1)", tag)
	}
	ds := ComputeDS(ksk, dns.GOST2012)
	if ds == nil || ds.KeyTag != 29468 || ds.Algorithm != dns.ECCGOST12 || ds.DigestType != dns.GOST2012 || ds.Digest != rfc9558KSKDSDigest {
		t.Fatalf("ComputeDS(GOST R 34.11-2012) = %v, want 29468 23 5 %s (RFC 9558 §4.1)", ds, rfc9558KSKDSDigest)
	}

	cv := NewCryptoValidator(nil)
	if matched, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk}); err != nil || len(matched) == 0 || matched[0].KeyTag() != 29468 {
		t.Fatalf("delegation match on the RFC 9558 DS: matched=%v err=%v", matched, err)
	}
	ds.Digest = "deadbeef"
	if _, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{ksk}); !errors.Is(err, ErrDSMismatch) {
		t.Fatalf("tampered GOST R 34.11-2012 DS: want ErrDSMismatch, got %v", err)
	}
}

// TestVerifyRRsetGOST2012Roundtrip signs an A RRset and a DNSKEY RRset with
// fresh keys and drives them through the production path, including the
// tampered-signature classification: ECC-GOST12 is a delegated-verified
// algorithm, so a bad signature is bogus, never EDE 1.
func TestVerifyRRsetGOST2012Roundtrip(t *testing.T) {
	cv := NewCryptoValidator(nil)
	zone := "gost2012.example.com"
	ksk, kskPrv := gost2012GenKey(t, zone, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPrv := gost2012GenKey(t, zone, dns.FlagZONE)

	rrset := []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	rrsig := gost2012SignRRset(t, zskPrv, zsk, rrset)
	if err := cv.VerifyRRset(rrset, rrsig, zsk); err != nil {
		t.Fatalf("valid ECC-GOST12 RRSIG rejected: %v", err)
	}

	keys := []dns.RR{ksk, zsk}
	keyRRSIG := gost2012SignRRset(t, kskPrv, ksk, keys)
	if err := cv.VerifyDNSKEYWithTrusted([]*dns.DNSKEY{ksk, zsk}, []*dns.DNSKEY{ksk}, []*dns.RRSIG{keyRRSIG}); err != nil {
		t.Fatalf("valid ECC-GOST12 DNSKEY RRset signature rejected: %v", err)
	}

	sig, err := base64.StdEncoding.DecodeString(rrsig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	sig[10] ^= 0xFF
	rrsig.Signature = base64.StdEncoding.EncodeToString(sig)
	if err := cv.VerifyRRset(rrset, rrsig, zsk); !errors.Is(err, ErrBogusSignature) {
		t.Fatalf("tampered ECC-GOST12 signature: want ErrBogusSignature, got %v", err)
	}
}

// TestVerifyGOST2012ShapeGuards covers the wire-shape rejections: wrong
// algorithm, wrong signature or public-key length, a public key that is not
// a curve point, and an r or s of zero (RFC 7091 §6.2 step 1).
func TestVerifyGOST2012ShapeGuards(t *testing.T) {
	zsk := rfc9558DNSKEY(dns.FlagZONE, rfc9558ZSKPublicKey)
	rrset, rrsig := rfc9558MXRRset()
	message := captureSignedData(t, rrsig, zsk, rrset)
	sig, err := base64.StdEncoding.DecodeString(rrsig.Signature)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := base64.StdEncoding.DecodeString(zsk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyGOST2012(zsk, message, sig) {
		t.Fatal("RFC 9558 vector rejected by verifyGOST2012")
	}

	zeroR := append([]byte(nil), sig...)
	clear(zeroR[gost2012SignatureLen/2:]) // r is the second half
	zeroS := append([]byte(nil), sig...)
	clear(zeroS[:gost2012SignatureLen/2])
	zeroX := append([]byte(nil), pub...)
	clear(zeroX[:gost2012PublicKeyLen/2]) // x = 0 is not on parameter set A

	for _, tt := range []struct {
		name    string
		key     *dns.DNSKEY
		signatu []byte
	}{
		{"other algorithm", &dns.DNSKEY{Hdr: zsk.Hdr, Flags: zsk.Flags, Protocol: zsk.Protocol, Algorithm: dns.ED448, PublicKey: zsk.PublicKey}, sig},
		{"63-octet signature", zsk, sig[:gost2012SignatureLen-1]},
		{"63-octet public key", &dns.DNSKEY{Hdr: zsk.Hdr, Flags: zsk.Flags, Protocol: zsk.Protocol, Algorithm: zsk.Algorithm, PublicKey: base64.StdEncoding.EncodeToString(pub[:gost2012PublicKeyLen-1])}, sig},
		{"all-zero public key", &dns.DNSKEY{Hdr: zsk.Hdr, Flags: zsk.Flags, Protocol: zsk.Protocol, Algorithm: zsk.Algorithm, PublicKey: base64.StdEncoding.EncodeToString(make([]byte, gost2012PublicKeyLen))}, sig},
		{"public key not on the curve", &dns.DNSKEY{Hdr: zsk.Hdr, Flags: zsk.Flags, Protocol: zsk.Protocol, Algorithm: zsk.Algorithm, PublicKey: base64.StdEncoding.EncodeToString(zeroX)}, sig},
		{"r = 0", zsk, zeroR},
		{"s = 0", zsk, zeroS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if verifyGOST2012(tt.key, message, tt.signatu) {
				t.Fatal("malformed input accepted")
			}
		})
	}
}

// TestValidateResponse_GOST2012Chain runs the whole chain walk over an
// ECC-GOST12 delegation: a digest-type-5 DS signed by the (ECDSA) root, a
// DNSKEY RRset the GOST KSK signs, and a GOST-signed A — the walk's
// supported-DS filter and the delegation, DNSKEY-set and RRset verifications
// end to end.
func TestValidateResponse_GOST2012Chain(t *testing.T) {
	env := newChainTestEnv(t)
	ksk, kskPrv := gost2012GenKey(t, "child.", dns.FlagSEP|dns.FlagZONE)
	zsk, zskPrv := gost2012GenKey(t, "child.", dns.FlagZONE)

	ds := ComputeDS(ksk, dns.GOST2012)
	ds.Hdr.TTL = 3600
	env.answers[rrsetKey{"child.", dns.TypeDS}] = append([]dns.RR{ds}, env.root.sign(t, []dns.RR{ds}, false))
	keys := []dns.RR{ksk, zsk}
	env.answers[rrsetKey{"child.", dns.TypeDNSKEY}] = append(keys, gost2012SignRRset(t, kskPrv, ksk, keys))

	a := &dns.A{Hdr: dns.Header{Name: "www.child.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	rrset := []dns.RR{a}
	resp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, append(rrset, gost2012SignRRset(t, zskPrv, zsk, rrset)), nil)
	if res := env.cv.ValidateResponse(context.Background(), resp, "u", env.lookup); res.Status != ChainSecure || res.Err != nil {
		t.Fatalf("status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}

	// A tampered A signature is bogus: the delegation proved the zone signed,
	// so the walk fails closed instead of reading it as unsigned.
	tampered := gost2012SignRRset(t, zskPrv, zsk, rrset)
	wire, err := base64.StdEncoding.DecodeString(tampered.Signature)
	if err != nil {
		t.Fatal(err)
	}
	wire[10] ^= 0xFF
	tampered.Signature = base64.StdEncoding.EncodeToString(wire)
	resp = makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, append(rrset, tampered), nil)
	if res := env.cv.ValidateResponse(context.Background(), resp, "u", env.lookup); res.Status != ChainBogus {
		t.Fatalf("tampered ECC-GOST12 RRSIG in a signed zone: status=%d err=%v, want ChainBogus", res.Status, res.Err)
	}
}

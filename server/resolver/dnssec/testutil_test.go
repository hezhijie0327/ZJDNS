// Helpers shared by the package's tests: test keys and signatures, record
// constructors, the chain-of-trust test environment (chainTestEnv), and the
// RFC 4034 §3.1.8.1 signed data a delegated verifier (algo_*.go) is handed.

package dnssec

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type chainTestZone struct {
	name    string
	ksk     *dns.DNSKEY
	kskPriv crypto.Signer
	zsk     *dns.DNSKEY
	zskPriv crypto.Signer
}

type chainTestEnv struct {
	cv      *CryptoValidator
	root    *chainTestZone
	child   *chainTestZone
	other   *chainTestZone
	answers map[rrsetKey][]dns.RR
	auth    map[rrsetKey][]dns.RR
	lookups atomic.Int32 // the signer path looks DS and DNSKEY up concurrently
}

// genTestKey generates an ECDSA P-256 key pair + DNSKEY + private key for signing.
func genTestKey(zone string, flags uint16) (*dns.DNSKEY, *ecdsa.PrivateKey) {
	dnskey := &dns.DNSKEY{
		Hdr:   dns.Header{Name: dnsutil.Fqdn(zone), Class: dns.ClassINET, TTL: 3600},
		Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
	}
	priv, _ := dnskey.Generate(256)
	return dnskey, priv.(*ecdsa.PrivateKey)
}

// signRRset signs an RRset with the given private key and returns the RRSIG.
func signRRset(rrset []dns.RR, signer string, priv crypto.Signer, keyTag uint16, alg uint8) *dns.RRSIG {
	rrsig := &dns.RRSIG{
		Hdr: dns.Header{
			Name:  dnsutil.Fqdn(signer),
			Class: dns.ClassINET,
			TTL:   3600,
		},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   alg,
		Labels:      uint8(dnsutil.Labels(rrset[0].Header().Name)), //nolint:gosec // G115: DNS label count — protocol-bounded byte
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  uint32(time.Now().Add(24 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		Inception:   uint32(time.Now().Add(-1 * time.Hour).Unix()), //nolint:gosec // G115: DNSSEC timestamp — protocol-bounded uint32
		KeyTag:      keyTag,
		SignerName:  dnsutil.Fqdn(signer),
	}
	_ = rrsig.Sign(priv, rrset, &dns.SignOption{})
	return rrsig
}

// aRec is a helper to create an A record with an IP address.
func aRec(name, ip string) *dns.A {
	return &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
}

func testCache() cache.Store {
	return cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
}

// captureSignedData runs miekg's RRSIG.Verify with a recording VerifyFunc
// to obtain the exact RFC 4034 §3.1.8.1 signed data the library hands to a
// delegated verifier — what a test signs for any algorithm in algo_*.go.
func captureSignedData(t *testing.T, rrsig *dns.RRSIG, dnskey *dns.DNSKEY, rrset []dns.RR) []byte {
	t.Helper()
	var captured []byte
	_ = rrsig.Verify(dnskey, rrset, &dns.SignOption{VerifyFunc: func(_ *dns.DNSKEY, message, _ []byte) bool {
		captured = append([]byte(nil), message...)
		return false
	}})
	if captured == nil {
		t.Fatal("VerifyFunc not invoked — signed data not captured")
	}
	return captured
}

func newTestZone(t *testing.T, name string) *chainTestZone {
	t.Helper()
	name = dnsutil.Canonical(dnsutil.Fqdn(name))
	ksk, kskPriv := genTestKey(name, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(name, dns.FlagZONE)
	return &chainTestZone{name: name, ksk: ksk, kskPriv: kskPriv, zsk: zsk, zskPriv: zskPriv}
}

func (z *chainTestZone) sign(t *testing.T, rrset []dns.RR, useKSK bool, labelsOverride ...uint8) *dns.RRSIG {
	t.Helper()
	signer := z.zskPriv
	keyTag := z.zsk.KeyTag()
	alg := z.zsk.Algorithm
	if useKSK {
		signer = z.kskPriv
		keyTag = z.ksk.KeyTag()
		alg = z.ksk.Algorithm
	}
	lbl := uint8(countLabels(rrset[0].Header().Name)) //nolint:gosec // G115: DNS label count fits in uint8
	if len(labelsOverride) > 0 {
		lbl = labelsOverride[0]
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: rrset[0].Header().Name, Class: dns.ClassINET, TTL: rrset[0].Header().TTL},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   alg,
		Labels:      lbl,
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  now + 3600,
		Inception:   now - 3600,
		KeyTag:      keyTag,
		SignerName:  z.name,
	}
	if err := sig.Sign(signer, rrset, &dns.SignOption{}); err != nil {
		t.Fatalf("sign %s/%s: %v", rrset[0].Header().Name, dns.TypeToString[sig.TypeCovered], err)
	}
	return sig
}

func (z *chainTestZone) dnskeyAnswer(t *testing.T) []dns.RR {
	t.Helper()
	rrset := []dns.RR{z.ksk, z.zsk}
	return append(rrset, z.sign(t, rrset, true))
}

func (z *chainTestZone) dsFor(t *testing.T, child *chainTestZone) []dns.RR {
	t.Helper()
	ds := child.ksk.ToDS(dns.SHA256)
	if ds == nil {
		t.Fatalf("ToDS failed for %s", child.name)
	}
	ds.Hdr.TTL = 3600
	rrset := []dns.RR{ds}
	return append(rrset, z.sign(t, rrset, false))
}

func (z *chainTestZone) signedA(t *testing.T, owner, ip string, labelsOverride ...uint8) []dns.RR {
	t.Helper()
	a := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn(owner)), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
	return []dns.RR{a, z.sign(t, []dns.RR{a}, false, labelsOverride...)}
}

func (z *chainTestZone) signedWildcardA(t *testing.T, wildcardOwner, expandedOwner, ip string) []dns.RR {
	t.Helper()
	wc := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn(wildcardOwner)), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
	// Sign the wildcard RRset literally (*.zone.), which sets sig.Labels to the
	// wildcard's non-asterisk label count; then expand both RR and RRSIG owner
	// names to expandedOwner as an authoritative server does (RFC 4035 §5.3.4).
	sig := z.sign(t, []dns.RR{wc}, false)
	expanded := dnsutil.Canonical(dnsutil.Fqdn(expandedOwner))
	wc.Hdr.Name = expanded
	sig.Hdr.Name = expanded
	return []dns.RR{wc, sig}
}

func (z *chainTestZone) signedNSEC(t *testing.T, owner, next string, types ...uint16) []dns.RR {
	t.Helper()
	n := &dns.NSEC{
		Hdr:        dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn(owner)), Class: dns.ClassINET, TTL: 300},
		NextDomain: dnsutil.Canonical(dnsutil.Fqdn(next)),
		TypeBitMap: types,
	}
	return []dns.RR{n, z.sign(t, []dns.RR{n}, false)}
}

func (z *chainTestZone) signedNSEC3(t *testing.T, ownerName, nextHash string, flags uint8, types ...uint16) []dns.RR {
	t.Helper()
	h := strings.ToLower(dnsutil.NSEC3Name(dnsutil.Canonical(dnsutil.Fqdn(ownerName)), "", 0))
	n := &dns.NSEC3{
		Hdr:        dns.Header{Name: h + "." + z.name, Class: dns.ClassINET, TTL: 300},
		Hash:       dns.SHA1,
		Flags:      flags,
		Iterations: 0,
		Salt:       "",
		NextDomain: strings.ToLower(nextHash),
		TypeBitMap: types,
	}
	return []dns.RR{n, z.sign(t, []dns.RR{n}, false)}
}

func newChainTestEnv(t *testing.T) *chainTestEnv {
	t.Helper()
	root := newTestZone(t, ".")
	child := newTestZone(t, "child.")
	other := newTestZone(t, "other.")

	cv := NewCryptoValidator(nil)
	cv.SetRootKeys([]*dns.DNSKEY{root.ksk})

	env := &chainTestEnv{
		cv:      cv,
		root:    root,
		child:   child,
		other:   other,
		answers: make(map[rrsetKey][]dns.RR),
		auth:    make(map[rrsetKey][]dns.RR),
	}
	env.answers[rrsetKey{".", dns.TypeDNSKEY}] = root.dnskeyAnswer(t)
	env.answers[rrsetKey{"child.", dns.TypeDS}] = root.dsFor(t, child)
	env.answers[rrsetKey{"child.", dns.TypeDNSKEY}] = child.dnskeyAnswer(t)
	env.answers[rrsetKey{"other.", dns.TypeDS}] = root.dsFor(t, other)
	env.answers[rrsetKey{"other.", dns.TypeDNSKEY}] = other.dnskeyAnswer(t)
	env.auth[rrsetKey{"unsigned.", dns.TypeDS}] = root.signedNSEC(t, "unsigned.", "zzz.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	return env
}

func (e *chainTestEnv) lookup(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	e.lookups.Add(1)
	key := rrsetKey{dnsutil.Canonical(dnsutil.Fqdn(name)), qtype}
	msg := &dns.Msg{Rcode: dns.RcodeSuccess}
	dnsutil.SetQuestion(msg, key.name, qtype)
	if ans, ok := e.answers[key]; ok {
		msg.Answer = slices.Clone(ans)
	}
	if ns, ok := e.auth[key]; ok {
		msg.Ns = slices.Clone(ns)
	}
	return msg, nil
}

func makeResponse(qname string, qtype, rcode uint16, answer, ns []dns.RR) *dns.Msg {
	m := &dns.Msg{
		Rcode:  rcode,
		Answer: answer,
		Ns:     ns,
	}
	dnsutil.SetQuestion(m, dnsutil.Canonical(dnsutil.Fqdn(qname)), qtype)
	return m
}

// isDenialOfExistenceValidNODATA is the NODATA shape of the denial validator
// with a fresh budget — the test entry point (the removed isNODATAValid sugar
// had no production caller).
func (c *CryptoValidator) isDenialOfExistenceValidNODATA(response *dns.Msg, qname string, qtype uint16, verifiedDNSKEYs []*dns.DNSKEY) (validated, adSuppressed bool, proof []dns.RR, err error) {
	return c.isDenialOfExistenceValid(response, qname, qtype, verifiedDNSKEYs, "NODATA", newWorkBudget())
}

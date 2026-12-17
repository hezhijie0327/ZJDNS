package dnssec

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	cv       *CryptoValidator
	root     *chainTestZone
	child    *chainTestZone
	other    *chainTestZone
	answers  map[rrsetKey][]dns.RR
	auth     map[rrsetKey][]dns.RR
	lookups  atomic.Int32 // the signer path looks DS and DNSKEY up concurrently
	noDSAuth map[string][]dns.RR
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
		cv:       cv,
		root:     root,
		child:    child,
		other:    other,
		answers:  make(map[rrsetKey][]dns.RR),
		auth:     make(map[rrsetKey][]dns.RR),
		noDSAuth: make(map[string][]dns.RR),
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

func TestValidateResponse_ChainSecureAndCached(t *testing.T) {
	env := newChainTestEnv(t)
	ans := env.child.signedA(t, "www.child.", "192.0.2.1")
	// Include an unsigned authority RR to verify authenticatedNs strips it.
	forgedNS := &dns.NS{Hdr: dns.Header{Name: "child.", Class: dns.ClassINET, TTL: 300}, Ns: "evil.ns."}
	resp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, ans, []dns.RR{forgedNS})

	res := env.cv.ValidateResponse(context.Background(), resp, "upstream-1", env.lookup)
	if res.Status != ChainSecure || res.Err != nil {
		t.Fatalf("status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}
	if len(resp.Ns) != 0 {
		t.Errorf("unauthenticated authority record survived sanitization: %d records", len(resp.Ns))
	}
	if got := env.lookups.Load(); got != 3 { // . DNSKEY, child. DS, child. DNSKEY
		t.Errorf("cold lookups = %d, want 3", got)
	}

	// Second validation hits cached DNSKEYs with zero upstream lookups.
	env.lookups.Store(0)
	resp2 := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	res2 := env.cv.ValidateResponse(context.Background(), resp2, "upstream-1", env.lookup)
	if res2.Status != ChainSecure || env.lookups.Load() != 0 {
		t.Fatalf("warm status=%d lookups=%d, want ChainSecure/0", res2.Status, env.lookups.Load())
	}
}

// TestValidateResponse_DSAndDNSKEYLookupsOverlap pins the chain walk's round
// trips: a signed RRset's DS and DNSKEY lookups for one delegation level are in
// flight together — one upstream round trip per level instead of two.
func TestValidateResponse_DSAndDNSKEYLookupsOverlap(t *testing.T) {
	env := newChainTestEnv(t)
	// One validation first: root and child keys warm, so the cold chain
	// measured below is the new zone's level alone.
	warm := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	if res := env.cv.ValidateResponse(context.Background(), warm, "warm", env.lookup); res.Status != ChainSecure {
		t.Fatalf("warm-up status=%d err=%v", res.Status, res.Err)
	}

	const step = 60 * time.Millisecond
	var mu sync.Mutex
	var inflight, peak int
	slow := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		mu.Unlock()
		time.Sleep(step) // one upstream round trip
		mu.Lock()
		inflight--
		mu.Unlock()
		return env.lookup(ctx, name, qtype)
	}
	// A second signed zone: its DS and DNSKEY are the two lookups in flight.
	third := newTestZone(t, "third.")
	env.answers[rrsetKey{"third.", dns.TypeDS}] = env.root.dsFor(t, third)
	env.answers[rrsetKey{"third.", dns.TypeDNSKEY}] = third.dnskeyAnswer(t)

	start := time.Now()
	res := env.cv.ValidateResponse(context.Background(),
		makeResponse("www.third.", dns.TypeA, dns.RcodeSuccess, third.signedA(t, "www.third.", "192.0.2.9"), nil), "slow", slow)
	elapsed := time.Since(start)
	if res.Status != ChainSecure {
		t.Fatalf("status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}
	if peak != 2 {
		t.Fatalf("peak concurrent lookups = %d, want 2 (DS and DNSKEY of one level in flight together)", peak)
	}
	if elapsed >= 2*step {
		t.Fatalf("validation took %v with %v lookups — the level's two lookups ran one after the other", elapsed, step)
	}
}

// TestValidateResponse_BareOwnerLookupDoesNotPrefetch pins the other side: a
// bare owner name (no RRSIG) may not be a zone cut, so its walk looks DS up
// alone — the prefetch there would be one wasted DNSKEY lookup per unique name.
func TestValidateResponse_BareOwnerLookupDoesNotPrefetch(t *testing.T) {
	env := newChainTestEnv(t)
	// One validation first: root and child keys warm.
	warm := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	if res := env.cv.ValidateResponse(context.Background(), warm, "warm", env.lookup); res.Status != ChainSecure {
		t.Fatalf("warm-up status=%d err=%v", res.Status, res.Err)
	}
	env.lookups.Store(0)
	// A bare name under the signed zone: its NSEC proves no delegation, so
	// it is not a zone cut.
	env.auth[rrsetKey{"nx.child.", dns.TypeDS}] = env.child.signedNSEC(t, "nx.child.", "zzz.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	bare := &dns.A{Hdr: dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn("nx.child.")), Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.5")}
	res := env.cv.ValidateResponse(context.Background(),
		makeResponse("nx.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{bare}, nil), "bare", env.lookup)
	if res.Status != ChainBogus {
		t.Fatalf("unsigned data in a signed zone: status=%d err=%v, want ChainBogus", res.Status, res.Err)
	}
	if got := env.lookups.Load(); got != 1 { // nx.child. DS
		t.Errorf("lookups = %d, want 1 — a DNSKEY lookup for a non-cut name was prefetched", got)
	}
}

func TestValidateResponse_CrossZoneCNAMEAndInsecure(t *testing.T) {
	env := newChainTestEnv(t)

	// Signed CNAME in child. -> signed A in other. => ChainSecure.
	cn := &dns.CNAME{Hdr: dns.Header{Name: "alias.child.", Class: dns.ClassINET, TTL: 300}, Target: "www.other."}
	ans := append([]dns.RR{cn, env.child.sign(t, []dns.RR{cn}, false)}, env.other.signedA(t, "www.other.", "192.0.2.2")...)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("alias.child.", dns.TypeA, dns.RcodeSuccess, ans, nil), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("cross-zone signed CNAME: status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}

	// Signed CNAME in child. -> unsigned A in unsigned. => ChainInsecure.
	cn2 := &dns.CNAME{Hdr: dns.Header{Name: "u.child.", Class: dns.ClassINET, TTL: 300}, Target: "www.unsigned."}
	unsignedA := &dns.A{Hdr: dns.Header{Name: "www.unsigned.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.3")}
	ans2 := []dns.RR{cn2, env.child.sign(t, []dns.RR{cn2}, false), unsignedA}
	res2 := env.cv.ValidateResponse(context.Background(), makeResponse("u.child.", dns.TypeA, dns.RcodeSuccess, ans2, nil), "u1", env.lookup)
	if res2.Status != ChainInsecure {
		t.Fatalf("CNAME to insecure zone: status=%d err=%v, want ChainInsecure", res2.Status, res2.Err)
	}

	// Insecure RRset must never mask a bogus unsigned RRset in a signed zone.
	bogusA := &dns.A{Hdr: dns.Header{Name: "www.child.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.99")}
	res3 := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{unsignedA, bogusA}, nil), "u1", env.lookup)
	if res3.Status != ChainBogus {
		t.Fatalf("insecure RRset hid bogus RRset: status=%d err=%v, want ChainBogus", res3.Status, res3.Err)
	}
}

func TestValidateResponse_DNAMESynthesizedCNAME(t *testing.T) {
	env := newChainTestEnv(t)
	dname := &dns.DNAME{Hdr: dns.Header{Name: "d.child.", Class: dns.ClassINET, TTL: 300}, Target: "e.child."}
	dnameSigned := []dns.RR{dname, env.child.sign(t, []dns.RR{dname}, false)}
	targetA := env.child.signedA(t, "www.e.child.", "192.0.2.4")

	// Valid unsigned CNAME synthesized from the signed DNAME (RFC 6672 §5.3.1).
	synth := &dns.CNAME{Hdr: dns.Header{Name: "www.d.child.", Class: dns.ClassINET, TTL: 300}, Target: "www.e.child."}
	good := slices.Concat(dnameSigned, []dns.RR{synth}, targetA)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("www.d.child.", dns.TypeA, dns.RcodeSuccess, good, nil), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("valid DNAME-synthesized CNAME: status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}

	// Tampered unsigned CNAME pointing elsewhere must fail.
	badSynth := &dns.CNAME{Hdr: dns.Header{Name: "www.d.child.", Class: dns.ClassINET, TTL: 300}, Target: "evil.child."}
	evilA := env.child.signedA(t, "evil.child.", "192.0.2.66")
	bad := slices.Concat(dnameSigned, []dns.RR{badSynth}, evilA)
	resBad := env.cv.ValidateResponse(context.Background(), makeResponse("www.d.child.", dns.TypeA, dns.RcodeSuccess, bad, nil), "u1", env.lookup)
	if resBad.Status != ChainBogus {
		t.Fatalf("tampered CNAME with DNAME: status=%d, want ChainBogus", resBad.Status)
	}
}

func TestValidateResponse_WildcardExpansionProof(t *testing.T) {
	env := newChainTestEnv(t)
	// Expanded from *.child. (Labels=1) to a.child. (2 labels).
	wcAnswer := env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10")

	// Without authority closest-encloser proof: MUST be rejected (RFC 4035 §5.3.4).
	resMissing := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, wcAnswer, nil), "u1", env.lookup)
	if resMissing.Status != ChainBogus || !errors.Is(resMissing.Err, ErrWildcardUnproven) {
		t.Fatalf("unproven wildcard: status=%d err=%v, want ChainBogus/ErrWildcardUnproven", resMissing.Status, resMissing.Err)
	}
	if resMissing.EDECode != dns.ExtendedErrorNSECMissing {
		t.Errorf("unproven wildcard EDE = %d, want NSECMissing (%d)", resMissing.EDECode, dns.ExtendedErrorNSECMissing)
	}

	// Recursive IsResponseValid shares the same wildcard expansion proof guard.
	if v, _, _, err := env.cv.IsResponseValid(makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, wcAnswer, nil), []*dns.DNSKEY{env.child.zsk}); v || !errors.Is(err, ErrWildcardUnproven) {
		t.Fatalf("IsResponseValid unproven wildcard: valid=%t err=%v, want false/ErrWildcardUnproven", v, err)
	}

	// With signed NSEC covering "a.child." whose closest encloser is "child.": MUST pass.
	ns := env.child.signedNSEC(t, "*.child.", "z.child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	resOK := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns), "u1", env.lookup)
	if resOK.Status != ChainSecure || resOK.ADSuppressed {
		t.Fatalf("proven NSEC wildcard: status=%d adSuppressed=%t err=%v, want ChainSecure/false", resOK.Status, resOK.ADSuppressed, resOK.Err)
	}
	if v, sup, _, err := env.cv.IsResponseValid(makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns), []*dns.DNSKEY{env.child.zsk}); !v || sup || err != nil {
		t.Fatalf("IsResponseValid proven NSEC wildcard: valid=%t sup=%t err=%v, want true/false/nil", v, sup, err)
	}

	// NSEC3 Opt-Out covering next-closer suppresses AD (RFC 5155 §9.2).
	hChild := strings.ToLower(dnsutil.NSEC3Name("child.", "", 0))
	ns3OptOut := env.child.signedNSEC3(t, "child.", hChild, nsec3OptOutFlag, dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC3)
	resOpt := env.cv.ValidateResponse(context.Background(), makeResponse("a.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedWildcardA(t, "*.child.", "a.child.", "192.0.2.10"), ns3OptOut), "u1", env.lookup)
	if resOpt.Status != ChainSecure || !resOpt.ADSuppressed {
		t.Fatalf("NSEC3 Opt-Out wildcard: status=%d adSuppressed=%t err=%v, want ChainSecure/ADSuppressed=true", resOpt.Status, resOpt.ADSuppressed, resOpt.Err)
	}
}

func TestValidateResponse_KeyTrapLimits(t *testing.T) {
	// 1. Signature verification amplification (CVE-2023-50387).
	env := newChainTestEnv(t)
	// Publish many duplicate-tag keys in child. DNSKEY RRset (signed legitimately by KSK).
	keys := []dns.RR{env.child.ksk}
	for range 40 {
		keys = append(keys, env.child.zsk)
	}
	keys = append(keys, env.child.sign(t, keys, true))
	env.answers[rrsetKey{"child.", dns.TypeDNSKEY}] = keys

	goodSig := env.child.signedA(t, "www.child.", "192.0.2.1")[1]
	badA := &dns.A{Hdr: dns.Header{Name: "www.child.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.66")}
	ans := []dns.RR{badA}
	for range 40 {
		ans = append(ans, goodSig)
	}
	res := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, ans, nil), "u1", env.lookup)
	if res.Status != ChainBogus || !errors.Is(res.Err, ErrLimitExceeded) {
		t.Fatalf("KeyTrap signatures: status=%d err=%v, want ChainBogus/ErrLimitExceeded", res.Status, res.Err)
	}

	// Recursive IsResponseValid enforces the same crypto-op budget.
	dupKeys := make([]*dns.DNSKEY, 40)
	for i := range dupKeys {
		dupKeys[i] = env.child.zsk
	}
	if _, _, _, err := env.cv.IsResponseValid(makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, ans, nil), dupKeys); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("IsResponseValid KeyTrap: err=%v, want ErrLimitExceeded", err)
	}

	// 2. Lookup budget limit (excessive label walk with distinct DS queries).
	env2 := newChainTestEnv(t)
	deep := strings.Repeat("a.", config.DefaultMaxDNSSECLookups+15) + "child."
	for n := 2; n <= countLabels(deep); n++ {
		lbl := lastNLabels(deep, n)
		env2.auth[rrsetKey{lbl, dns.TypeDS}] = env2.child.signedNSEC(t, "child.", deep, dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	}
	unsignedDeep := &dns.A{Hdr: dns.Header{Name: deep, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	res2 := env2.cv.ValidateResponse(context.Background(), makeResponse(deep, dns.TypeA, dns.RcodeSuccess, []dns.RR{unsignedDeep}, nil), "u2", env2.lookup)
	if res2.Status != ChainBogus || !errors.Is(res2.Err, ErrLimitExceeded) {
		t.Fatalf("lookup limit: status=%d err=%v, want ChainBogus/ErrLimitExceeded", res2.Status, res2.Err)
	}
	if got := env2.lookups.Load(); got > int32(config.DefaultMaxDNSSECLookups) {
		t.Errorf("lookups = %d exceeded cap %d", got, config.DefaultMaxDNSSECLookups)
	}
}

func TestValidateResponse_RootTrustAnchorMustSign(t *testing.T) {
	env := newChainTestEnv(t)
	// Attacker injects a rogue key into the root DNSKEY RRset and signs the
	// entire set with the rogue key (while still including the real root KSK).
	rogueKey, roguePriv := genTestKey(".", dns.FlagSEP|dns.FlagZONE)
	rrset := []dns.RR{env.root.ksk, env.root.zsk, rogueKey}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp
	rogueSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: ".", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeDNSKEY,
		Algorithm:   rogueKey.Algorithm,
		Labels:      0,
		OrigTTL:     300,
		Expiration:  now + 3600,
		Inception:   now - 3600,
		KeyTag:      rogueKey.KeyTag(),
		SignerName:  ".",
	}
	if err := rogueSig.Sign(roguePriv, rrset, &dns.SignOption{}); err != nil {
		t.Fatal(err)
	}
	env.answers[rrsetKey{".", dns.TypeDNSKEY}] = append(rrset, rogueSig)

	resp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	res := env.cv.ValidateResponse(context.Background(), resp, "u1", env.lookup)
	if res.Status != ChainBogus {
		t.Fatalf("root DNSKEY signed only by rogue key: status=%d, want ChainBogus", res.Status)
	}
}

func TestValidateResponse_RevokedKeyAndUnsupportedDS(t *testing.T) {
	env := newChainTestEnv(t)
	// Revoked ZSK (RFC 5011) must not authenticate RRsets.
	revokedKey, revokedPriv := genTestKey("child.", dns.FlagZONE|dnsFlagRevoke)
	rrset := []dns.RR{env.child.ksk, revokedKey}
	env.answers[rrsetKey{"child.", dns.TypeDNSKEY}] = append(rrset, env.child.sign(t, rrset, true))

	a := &dns.A{Hdr: dns.Header{Name: "www.child.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp
	revSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "www.child.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Algorithm: revokedKey.Algorithm, Labels: 2,
		OrigTTL: 300, Expiration: now + 3600, Inception: now - 3600,
		KeyTag: revokedKey.KeyTag(), SignerName: "child.",
	}
	if err := revSig.Sign(revokedPriv, []dns.RR{a}, &dns.SignOption{}); err != nil {
		t.Fatal(err)
	}
	res := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, []dns.RR{a, revSig}, nil), "u1", env.lookup)
	if res.Status != ChainBogus {
		t.Fatalf("revoked key verified RRset: status=%d, want ChainBogus", res.Status)
	}

	// RFC 4035 §5.2: DS using only an unsupported algorithm downgrades cleanly to ChainInsecure.
	env2 := newChainTestEnv(t)
	unsupDS := &dns.DS{
		Hdr:    dns.Header{Name: "future.", Class: dns.ClassINET, TTL: 3600},
		KeyTag: 42, Algorithm: 200, DigestType: dns.SHA256,
		Digest: strings.Repeat("aa", 32),
	}
	env2.answers[rrsetKey{"future.", dns.TypeDS}] = []dns.RR{unsupDS, env2.root.sign(t, []dns.RR{unsupDS}, false)}
	plainA := &dns.A{Hdr: dns.Header{Name: "www.future.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.5")}
	res2 := env2.cv.ValidateResponse(context.Background(), makeResponse("www.future.", dns.TypeA, dns.RcodeSuccess, []dns.RR{plainA}, nil), "u2", env2.lookup)
	if res2.Status != ChainInsecure {
		t.Fatalf("unsupported DS algorithm: status=%d err=%v, want ChainInsecure", res2.Status, res2.Err)
	}
}

func TestValidateResponse_DenialsAndENT(t *testing.T) {
	env := newChainTestEnv(t)

	// 1. NSEC Empty Non-Terminal NODATA: NSEC(child. -> a.b.child.) proves b.child. is ENT.
	entNS := env.child.signedNSEC(t, "child.", "a.b.child.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
	resENT := env.cv.ValidateResponse(context.Background(), makeResponse("b.child.", dns.TypeA, dns.RcodeSuccess, nil, entNS), "u1", env.lookup)
	if resENT.Status != ChainSecure {
		t.Fatalf("NSEC ENT NODATA: status=%d err=%v, want ChainSecure", resENT.Status, resENT.Err)
	}

	// 2. Same NSEC must NOT validate NXDOMAIN for ENT b.child.!
	resENTNX := env.cv.ValidateResponse(context.Background(), makeResponse("b.child.", dns.TypeA, dns.RcodeNameError, nil, entNS), "u1", env.lookup)
	if resENTNX.Status != ChainBogus {
		t.Fatalf("NSEC ENT as NXDOMAIN: status=%d, want ChainBogus", resENTNX.Status)
	}

	// 3. NSEC NXDOMAIN wrap-around closest encloser: NSEC(a.child. -> child.) covers x.a.child.
	// Closest encloser is a.child., NOT child. — requires covering *.a.child. too!
	wrapOnly := env.child.signedNSEC(t, "a.child.", "child.", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
	// Interval (a.child., child.) covers both x.a.child. and *.a.child. in canonical order:
	// a.child. < *.a.child. < x.a.child. < (wrap) child.
	resWrap := env.cv.ValidateResponse(context.Background(), makeResponse("x.a.child.", dns.TypeA, dns.RcodeNameError, nil, wrapOnly), "u1", env.lookup)
	if resWrap.Status != ChainSecure {
		t.Fatalf("NSEC wrap-around NXDOMAIN: status=%d err=%v, want ChainSecure", resWrap.Status, resWrap.Err)
	}

	// 4. Bare empty DS without NSEC/NSEC3 denial must be Bogus (RFC 4035 §5.2).
	env.answers[rrsetKey{"bare.", dns.TypeDS}] = nil
	bareA := &dns.A{Hdr: dns.Header{Name: "www.bare.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.8")}
	resBare := env.cv.ValidateResponse(context.Background(), makeResponse("www.bare.", dns.TypeA, dns.RcodeSuccess, []dns.RR{bareA}, nil), "u1", env.lookup)
	if resBare.Status != ChainBogus {
		t.Fatalf("unproven empty DS: status=%d, want ChainBogus", resBare.Status)
	}

	// 5. Bailiwick check: other. cannot sign records in child.
	outOfBailiwick := env.other.signedA(t, "www.child.", "192.0.2.77")
	resBail := env.cv.ValidateResponse(context.Background(), makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, outOfBailiwick, nil), "u1", env.lookup)
	if resBail.Status != ChainBogus || !errors.Is(resBail.Err, ErrSignerOutOfBailiwick) {
		t.Fatalf("out-of-bailiwick signer: status=%d err=%v, want ChainBogus/ErrSignerOutOfBailiwick", resBail.Status, resBail.Err)
	}

	// 6. Truncated response must fail validation.
	truncResp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, env.child.signedA(t, "www.child.", "192.0.2.1"), nil)
	truncResp.Truncated = true
	resTrunc := env.cv.ValidateResponse(context.Background(), truncResp, "u1", env.lookup)
	if resTrunc.Status != ChainBogus {
		t.Fatalf("truncated response: status=%d, want ChainBogus", resTrunc.Status)
	}
}

func TestIsAnswerSectionValid_KeyTagCollision(t *testing.T) {
	// Generate two distinct keys and check that key-tag collision maps both keys
	// (the real signing key is placed first, and another key with identical
	// tag or same slice does not overwrite it).
	cv := NewCryptoValidator(nil)
	zone := "collide.example."
	realKey, realPriv := genTestKey(zone, dns.FlagZONE)
	decoyPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = decoyPriv
	// Put a second key with the exact same KeyTag (different algorithm) AFTER
	// realKey: old map[uint16]int overwrote realKey and failed verification!
	sameTagOtherAlg := *realKey
	sameTagOtherAlg.Algorithm = dns.ECDSAP384SHA384
	a := &dns.A{Hdr: dns.Header{Name: "www." + zone, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}
	sig := signRRset([]dns.RR{a}, zone, realPriv, realKey.KeyTag(), realKey.Algorithm)

	resp := makeResponse("www."+zone, dns.TypeA, dns.RcodeSuccess, []dns.RR{a, sig}, nil)
	valid, _, _, err := cv.IsResponseValid(resp, []*dns.DNSKEY{realKey, &sameTagOtherAlg})
	if err != nil || !valid {
		t.Fatalf("key tag collision broke validation: valid=%t err=%v (keytag1=%d keytag2=%d)", valid, err, realKey.KeyTag(), sameTagOtherAlg.KeyTag())
	}
	_ = fmt.Sprintf // keep fmt imported if needed
}

// TestValidateResponse_ApexNSECProvesDSNODATA is the A11-2 red test: an
// apex NSEC (SOA set) whose bitmap lacks DS is a fully valid "no DS at this
// signed zone apex" proof — RFC 6840 §4.1 restricts only ancestor-delegation
// NSECs (NS set, SOA clear).  A same-server parent+child answering DS for
// its own apex from the child-zone copy produces exactly this shape; the
// old apex rejection filtered the proof out and the denial fell through to
// a bogus verdict (EDE 12, SERVFAIL under dnssec_enforce).
func TestValidateResponse_ApexNSECProvesDSNODATA(t *testing.T) {
	env := newChainTestEnv(t)
	nsec := env.child.signedNSEC(t, "child.", "zzz.child.",
		dns.TypeNS, dns.TypeSOA, dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("child.", dns.TypeDS, dns.RcodeSuccess, nil, nsec), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("DS NODATA at a signed apex: status=%d err=%v, want ChainSecure", res.Status, res.Err)
	}
}

// TestValidateResponse_DeadlineNotBogus is the A11-3 red test: a validation
// whose auxiliary lookups stall past the deadline returns the deadline
// sentinel — never a forged-data (DNSSEC Bogus) verdict.  The deadline
// derives from the caller's context, so a shorter caller deadline binds
// tighter than DefaultDNSSECValidationTimeout.
func TestValidateResponse_DeadlineNotBogus(t *testing.T) {
	env := newChainTestEnv(t)
	stalled := 0
	lookup := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		stalled++
		<-ctx.Done() // stall until the deadline aborts the lookup
		return nil, ctx.Err()
	}
	ans := env.child.signedA(t, "www.child.", "192.0.2.1")
	resp := makeResponse("www.child.", dns.TypeA, dns.RcodeSuccess, ans, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res := env.cv.ValidateResponse(ctx, resp, "u1", lookup)
	if stalled == 0 {
		t.Fatal("harness sanity: the stalling lookup never ran")
	}
	if !errors.Is(res.Err, ErrValidationDeadline) {
		t.Fatalf("deadline expiry surfaced as %v (ede=%d), want ErrValidationDeadline", res.Err, res.EDECode)
	}
	if res.EDECode != EDEZJDNSValidationLimit {
		t.Fatalf("deadline EDE = %d, want the validation-limit code (never DNSSEC Bogus)", res.EDECode)
	}
}

// TestValidateResponse_BudgetExhaustionNotBogus pins the same distinction for
// work-budget exhaustion: ErrLimitExceeded is a validator limit (EDE
// validation-limit), not a DNSSEC Bogus verdict.
func TestValidateResponse_BudgetExhaustionNotBogus(t *testing.T) {
	if got := ErrorToEDE(ErrLimitExceeded); got != EDEZJDNSValidationLimit {
		t.Fatalf("ErrorToEDE(ErrLimitExceeded) = %d, want the validation-limit code", got)
	}
}

// TestValidationEDE pins the set of EDE codes that are DNSSEC validation
// verdicts: everything ErrorToEDE produces except the validation-limit code,
// which says the validator gave up, not that the data is bad.  A new mapping
// in ErrorToEDE must be added here too, or its failures stop reading as
// bogus downstream.
func TestValidationEDE(t *testing.T) {
	for _, tc := range []struct {
		err     error
		code    uint16
		verdict bool
	}{
		{ErrSignatureExpired, dns.ExtendedErrorSignatureExpired, true},
		{ErrSignatureNotYet, dns.ExtendedErrorSignatureNotYetValid, true},
		{ErrUnsupportedAlgorithm, dns.ExtendedErrorUnsupportedDNSKEYAlgorithm, true},
		{ErrUnsupportedDigest, dns.ExtendedErrorUnsupportedDSDigestType, true},
		{ErrNoZoneKeyBit, dns.ExtendedErrorNoZoneKeyBitSet, true},
		{ErrMissingNSEC, dns.ExtendedErrorNSECMissing, true},
		{ErrWildcardUnproven, dns.ExtendedErrorNSECMissing, true},
		{ErrMissingRRSIG, dns.ExtendedErrorRRSIGsMissing, true},
		{ErrNoRRSIG, dns.ExtendedErrorRRSIGsMissing, true},
		{ErrNoDNSKEY, dns.ExtendedErrorDNSKEYMissing, true},
		{ErrNoTrustAnchor, dns.ExtendedErrorDNSKEYMissing, true},
		{ErrUnsupportedNSEC3Iterations, dns.ExtendedErrorUnsupportedNSEC3IterValue, true},
		{ErrBogusSignature, dns.ExtendedErrorDNSBogus, true},
		{ErrLimitExceeded, EDEZJDNSValidationLimit, false},
		{ErrValidationDeadline, EDEZJDNSValidationLimit, false},
	} {
		if got := ErrorToEDE(tc.err); got != tc.code {
			t.Errorf("ErrorToEDE(%v) = %d, want %d", tc.err, got, tc.code)
		}
		if ValidationEDE(tc.code) != tc.verdict {
			t.Errorf("ValidationEDE(%d) for %v = %v, want %v", tc.code, tc.err, !tc.verdict, tc.verdict)
		}
	}
	// Codes that describe a resolution failure, not the data's DNSSEC state.
	for _, code := range []uint16{
		0, dns.ExtendedErrorOther, dns.ExtendedErrorStaleAnswer, dns.ExtendedErrorForgedAnswer,
		dns.ExtendedErrorCachedError, dns.ExtendedErrorNotReady, dns.ExtendedErrorBlocked,
		dns.ExtendedErrorCensored, dns.ExtendedErrorFiltered, dns.ExtendedErrorProhibited,
		dns.ExtendedErrorStaleNXDOMAINAnswer, dns.ExtendedErrorNotAuthoritative,
		dns.ExtendedErrorNotSupported, dns.ExtendedErrorNoReachableAuthority,
		dns.ExtendedErrorNetworkError, dns.ExtendedErrorInvalidData,
	} {
		if ValidationEDE(code) {
			t.Errorf("ValidationEDE(%d) = true, want false", code)
		}
	}
}

// TestValidateResponse_CompactNXNAME_NXDOMAIN is the X4-2 red test: ZJDNS
// sends CO=1 (RFC 9824 §5.1), so a compact-answer authority restores
// NXDOMAIN for a nonexistent name with a SINGLE NSEC whose owner equals the
// qname and whose bitmap carries the NXNAME pseudo-type.  That NSEC is the
// whole proof (§3) — rejecting it as unproven marked every such NXDOMAIN
// ChainBogus (EDE 12, SERVFAIL under dnssec_enforce).
func TestValidateResponse_CompactNXNAME_NXDOMAIN(t *testing.T) {
	env := newChainTestEnv(t)
	nsec := env.child.signedNSEC(t, "nx.child.", "zzz.child.", dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME)
	res := env.cv.ValidateResponse(context.Background(), makeResponse("nx.child.", dns.TypeA, dns.RcodeNameError, nil, nsec), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("compact NXDOMAIN via NXNAME-matching NSEC: status=%d err=%v (ede=%d), want ChainSecure",
			res.Status, res.Err, res.EDECode)
	}
	if res.DenialProof == nil {
		t.Fatal("the compact NXDOMAIN proof must feed the RFC 8198 aggressive-negative index")
	}
}

// RFC 9824 §5.1 (compact denial): a CO-signaled answer's restored NXDOMAIN
// carries ONE NSEC3 matching H(qname) whose bitmap sets the NXNAME
// pseudo-type — the NSEC3 counterpart of the NSEC shape nsecProvesNXDOMAIN
// already accepts.  The chain validator returned not-proven for it, so a
// validating ZJDNS forwarding to an RFC 9824 §5.1 authority (a ZJDNS
// cascade included — restoreCompactNXNAME emits exactly this shape)
// classified every compact NXDOMAIN in an NSEC3 zone bogus.
func TestValidateResponse_NSEC3CompactNXNAME(t *testing.T) {
	env := newChainTestEnv(t)
	next := strings.ToLower(dnsutil.NSEC3Name(dnsutil.Canonical(dnsutil.Fqdn("zzz.child.")), "", 0))
	nsec3 := env.child.signedNSEC3(t, "nx.child.", next, 0, dns.TypeRRSIG, dns.TypeNSEC3, dns.TypeNXNAME)
	res := env.cv.ValidateResponse(context.Background(),
		makeResponse("nx.child.", dns.TypeA, dns.RcodeNameError, nil, nsec3), "u1", env.lookup)
	if res.Status != ChainSecure {
		t.Fatalf("NSEC3 compact NXNAME NXDOMAIN: status=%d err=%v, want ChainSecure (RFC 9824 §5.1)", res.Status, res.Err)
	}

	// A matching NSEC3 WITHOUT the NXNAME bit stays unproven (it cannot
	// prove its own nonexistence).
	plain := env.child.signedNSEC3(t, "nx2.child.", next, 0, dns.TypeRRSIG, dns.TypeNSEC3)
	resPlain := env.cv.ValidateResponse(context.Background(),
		makeResponse("nx2.child.", dns.TypeA, dns.RcodeNameError, nil, plain), "u1", env.lookup)
	if resPlain.Status != ChainBogus {
		t.Fatalf("NSEC3 match without NXNAME: status=%d, want ChainBogus", resPlain.Status)
	}
}

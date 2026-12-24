package dnssec

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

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

func TestFullDNSSECChain(t *testing.T) {
	store := testCache()
	t.Cleanup(func() { _ = store.Close() })
	cv := NewCryptoValidator(store)
	childZone := "child.example.net"

	childKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	childZSK, childZSKPriv := genTestKey(childZone, dns.FlagZONE)
	ds := childKSK.ToDS(dns.SHA256)

	// Step 1: verify child DNSKEY against parent DS
	matched, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{childKSK, childZSK})
	if err != nil {
		t.Fatalf("DS→DNSKEY should match: %v", err)
	}
	if len(matched) == 0 || matched[0].KeyTag() != childKSK.KeyTag() {
		t.Fatalf("matched wrong key: tag %v != %d", matched, childKSK.KeyTag())
	}
	cv.CacheZoneKeys(childZone, []*dns.DNSKEY{childKSK, childZSK}, nil)

	// Step 2: verify a signed A record against child's verified DNSKEYs
	aRec := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Fqdn(childZone), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("198.51.100.1"),
	}
	rrsig := signRRset([]dns.RR{aRec}, childZone, childZSKPriv, childZSK.KeyTag(), dns.ECDSAP256SHA256)
	response := &dns.Msg{
		Rcode:  dns.RcodeSuccess,
		Answer: []dns.RR{aRec, rrsig},
	}

	verifiedKeys := cv.ZoneKeys(childZone)
	if len(verifiedKeys) == 0 {
		t.Fatal("zone keys not cached")
	}
	validated, _, _, err := cv.IsResponseValid(response, verifiedKeys)
	if err != nil {
		t.Errorf("full chain validation should pass: %v", err)
	}
	if !validated {
		t.Error("full chain should produce validated=true")
	}
}

func TestDNSSEC_BogusDelegation(t *testing.T) {
	cv := NewCryptoValidator(nil)
	childZone := "bogus.example.com"

	realKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)
	ds := realKSK.ToDS(dns.SHA256)

	// Child presents a DIFFERENT KSK (not matching the DS)
	fakeKSK, _ := genTestKey(childZone, dns.FlagSEP|dns.FlagZONE)

	_, err := cv.VerifyDelegationDSAll([]*dns.DS{ds}, []*dns.DNSKEY{fakeKSK})
	if err == nil {
		t.Error("bogus delegation: DS from parent must not match a different child KSK")
	}
}

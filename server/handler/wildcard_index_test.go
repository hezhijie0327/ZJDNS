package handler

// RFC 8198 §5.3 gating (audit item #5): the wildcard index may only be fed
// from cryptographic validation (QueryResult.CryptoValidated — the recursive
// chain of trust), never from the forwarding AD-flag heuristic.

import (
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/resolver"

	"codeberg.org/miekg/dns"
)

// wildcardIndexFixture builds a wildcard-expanded answer (RFC 4035 §5.3.4:
// owner labels 3 > RRSIG Labels 2) plus the denial proof for a sibling name.
func wildcardIndexFixture(t *testing.T) (answer, authority, proof []dns.RR) {
	t.Helper()
	a := &dns.A{
		Hdr:  dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "www.example.com.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeA, Labels: 2, SignerName: "example.com.", OrigTTL: 300,
	}
	soa := &dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 900}, Minttl: 60}
	cover := &dns.NSEC{
		Hdr:        dns.Header{Name: "aaaa.example.com.", Class: dns.ClassINET, TTL: 300},
		NextDomain: "zzzz.example.com.", TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC},
	}
	coverSig := &dns.RRSIG{
		Hdr:         dns.Header{Name: "aaaa.example.com.", Class: dns.ClassINET, TTL: 300},
		TypeCovered: dns.TypeNSEC, SignerName: "example.com.", OrigTTL: 300,
	}
	return []dns.RR{a, sig}, []dns.RR{soa, sig, coverSig}, []dns.RR{cover}
}

// TestStoreIfCacheable_WildcardIndexNeedsCryptoValidation pins the index-side
// half of audit item #5: a forwarded result whose Validated flag came from
// the upstream AD heuristic must not feed the wildcard index, while an
// identically shaped crypto-validated result does — verifiable end-to-end via
// SynthesizeWildcard on a name the cached denial covers.
func TestStoreIfCacheable_WildcardIndexNeedsCryptoValidation(t *testing.T) {
	answer, authority, proof := wildcardIndexFixture(t)

	// Forwarded AD-heuristic shape: Validated=true only from the heuristic.
	heuristic := &resolver.QueryResult{
		Cacheable: true, Answer: answer, Authority: authority,
		Validated: true, CryptoValidated: false, Rcode: dns.RcodeSuccess,
	}
	store1 := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store1.Close() })
	if !StoreIfCacheable(store1, "www.example.com.", dns.TypeA, dns.ClassINET, nil, heuristic) {
		t.Fatal("the heuristic-validated result itself is cacheable and must be stored")
	}
	// The denial index rides along via DenialProof, so the wildcard-table
	// miss below isolates the IndexWildcard gate.
	heuristic.DenialProof = proof
	if !StoreIfCacheable(store1, "www.example.com.", dns.TypeA, dns.ClassINET, nil, heuristic) {
		t.Fatal("refeed with proof must still store")
	}
	if _, _, ok := store1.SynthesizeWildcard("new.example.com.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("forwarded AD heuristic must not feed the wildcard index (RFC 8198 §5.3)")
	}

	// Crypto-validated shape: same records, real chain-of-trust verdict.
	crypto := &resolver.QueryResult{
		Cacheable: true, Answer: answer, Authority: authority, DenialProof: proof,
		Validated: true, CryptoValidated: true, Rcode: dns.RcodeSuccess,
	}
	store2 := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store2.Close() })
	if !StoreIfCacheable(store2, "www.example.com.", dns.TypeA, dns.ClassINET, nil, crypto) {
		t.Fatal("crypto-validated result must be stored")
	}
	ans, _, ok := store2.SynthesizeWildcard("new.example.com.", dns.TypeA, dns.ClassINET)
	if !ok {
		t.Fatal("crypto-validated wildcard answer must feed the wildcard index")
	}
	if len(ans) == 0 {
		t.Fatal("synthesized wildcard answer must carry the rewritten expansion")
	}
	if got := ans[0].Header().Name; got != "new.example.com." {
		t.Errorf("synthesized owner = %s, want new.example.com. (RFC 4035 §5.3.2 rewrite)", got)
	}

	// ECS-scoped wildcard answer must NOT feed the global wildcard index.
	storeECS := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = storeECS.Close() })
	ecsCrypto := &resolver.QueryResult{
		Cacheable: true, Answer: answer, Authority: authority, DenialProof: proof,
		Validated: true, CryptoValidated: true, Rcode: dns.RcodeSuccess,
		ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 24, Address: []byte{192, 0, 2, 0}},
	}
	if !StoreIfCacheable(storeECS, "www.example.com.", dns.TypeA, dns.ClassINET, ecsCrypto.ECS, ecsCrypto) {
		t.Fatal("ECS-scoped result itself must still be stored in ECS-keyed cache")
	}
	if _, _, ok := storeECS.SynthesizeWildcard("new.example.com.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("ECS-scoped wildcard expansion must not pollute the global wildcard index")
	}
}

// TestStoreIfCacheable_WildcardIndexGeneralBehindECS pins the default-config
// path of the index gate: with ecs on, every public client's query
// carries an option, so "no client ECS" never held and the index stayed
// empty.  A general answer — authoritative SCOPE 0 (RFC 7871 §7.2.1) — feeds
// it; a silent authoritative behind an ECS-bearing query is scoped to the
// queried prefix (§7.3.1) and stays out.
func TestStoreIfCacheable_WildcardIndexGeneralBehindECS(t *testing.T) {
	answer, authority, proof := wildcardIndexFixture(t)
	clientECS := &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: netip.MustParseAddr("198.51.100.7").AsSlice()}
	clientECS.Normalize()

	general := &resolver.QueryResult{
		Cacheable: true, Answer: answer, Authority: authority, DenialProof: proof,
		Validated: true, CryptoValidated: true, Rcode: dns.RcodeSuccess,
		ECS: &edns.ECSOption{Family: 1, SourcePrefix: 24, ScopePrefix: 0, Address: netip.MustParseAddr("198.51.100.0").AsSlice()},
	}
	storeGeneral := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = storeGeneral.Close() })
	if !StoreIfCacheable(storeGeneral, "www.example.com.", dns.TypeA, dns.ClassINET, clientECS, general) {
		t.Fatal("the general result must be stored")
	}
	if _, _, ok := storeGeneral.SynthesizeWildcard("new.example.com.", dns.TypeA, dns.ClassINET); !ok {
		t.Fatal("a SCOPE 0 answer behind a client ECS option must feed the wildcard index")
	}

	silent := &resolver.QueryResult{
		Cacheable: true, Answer: answer, Authority: authority, DenialProof: proof,
		Validated: true, CryptoValidated: true, Rcode: dns.RcodeSuccess,
	}
	storeSilent := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = storeSilent.Close() })
	if !StoreIfCacheable(storeSilent, "www.example.com.", dns.TypeA, dns.ClassINET, clientECS, silent) {
		t.Fatal("the scoped result must still be stored under its ECS key")
	}
	if _, _, ok := storeSilent.SynthesizeWildcard("new.example.com.", dns.TypeA, dns.ClassINET); ok {
		t.Fatal("an authoritative silent behind an ECS-bearing query is scoped to the queried prefix — it must stay out of the index")
	}
}

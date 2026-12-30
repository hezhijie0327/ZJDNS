package middleware

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/edns"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

// aggressiveNSECFixture feeds the denial index the way StoreIfCacheable does
// after a validated recursive NXDOMAIN for cat.example.com: the covering
// NSEC plus the wildcard-denial NSEC (RFC 4035 §5.4 step 6).
func aggressiveNSECFixture(t *testing.T, store cache.Store) {
	t.Helper()
	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
	cover := &dns.NSEC{
		Hdr:        dns.Header{Name: "albatross.example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "elephant.example.com.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
	}
	wild := &dns.NSEC{
		Hdr:        dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "albatross.example.com.",
		TypeBitMap: []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG},
	}
	proof := []dns.RR{cover, wild}
	authority := []dns.RR{
		soa, cover, wild,
		&dns.RRSIG{Hdr: dns.Header{Name: cover.Hdr.Name, Class: dns.ClassINET, TTL: 86400}, TypeCovered: dns.TypeNSEC},
		&dns.RRSIG{Hdr: dns.Header{Name: wild.Hdr.Name, Class: dns.ClassINET, TTL: 86400}, TypeCovered: dns.TypeNSEC},
	}
	store.IndexNegative("cat.example.com.", dns.ClassINET, proof, authority)
}

// runCacheLookup runs the Stats→CacheLookup chain for one query and reports
// whether the next handler ran plus the served response.
func runCacheLookup(t *testing.T, store cache.Store, aggressive, dns64 bool, req *dns.Msg, qname string, qtype uint16) (*handler.QueryContext, bool, error) {
	t.Helper()
	nextRan := false
	next := handler.QueryHandlerFunc(func(ctx context.Context, qctx *handler.QueryContext) error {
		nextRan = true
		return nil
	})
	m := (&Stats{store: store}).Wrap((&CacheLookup{
		store:          store,
		aggressiveNSEC: aggressive,
		dns64:          dns64,
	}).Wrap(next))
	qctx := initQuestion(&handler.QueryContext{
		Req:      req,
		Qname:    qname,
		Qtype:    qtype,
		Protocol: "udp",
		// The EDNS middleware's parse output (edns.go): the DO bit the
		// serve gates downstream read.  This rig skips that middleware.
		ClientRequestedDNSSEC: req.Security,
	})
	err := m.ServeDNS(context.Background(), qctx)
	return qctx, nextRan, err
}

func TestCacheLookup_SynthesizesNegative(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	aggressiveNSECFixture(t, store)

	req := testQuery(t)
	req.Question[0].Header().Name = "dog.example.com."
	qctx, nextRan, err := runCacheLookup(t, store, true, false, req, "dog.example.com.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("next chain invoked despite a synthesizable NSEC range")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("served rcode = %v, want NXDOMAIN", qctx.Res)
	}
	if qctx.Result != "hit" {
		t.Fatalf("Result = %q, want hit", qctx.Result)
	}

	// The synthesized denial was written through the normal cache path: a
	// second query must now be a plain cache hit (no re-synthesis needed).
	if entry, found, expired := store.Get("dog.example.com.", dns.TypeA, dns.ClassINET, nil); !found || expired {
		t.Fatalf("synthesized negative not persisted: found=%v expired=%v", found, expired)
	} else {
		entry.ReleaseOffsets()
	}
}

func TestCacheLookup_AggressiveNSECGates(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	aggressiveNSECFixture(t, store)

	// Feature disabled → normal resolution.
	req := testQuery(t)
	req.Question[0].Header().Name = "dog.example.com."
	if _, nextRan, err := runCacheLookup(t, store, false, false, req, "dog.example.com.", dns.TypeA); err != nil || !nextRan {
		t.Fatalf("disabled feature: nextRan=%v err=%v, want fall-through", nextRan, err)
	}

	// CD bit set → RFC 8198 App. A: resolve as usual.
	req = testQuery(t)
	req.Question[0].Header().Name = "dog.example.com."
	req.CheckingDisabled = true
	if _, nextRan, err := runCacheLookup(t, store, true, false, req, "dog.example.com.", dns.TypeA); err != nil || !nextRan {
		t.Fatalf("CD bit: nextRan=%v err=%v, want fall-through", nextRan, err)
	}

	// DNS64 wired + AAAA query → skip synthesis (RFC 6147 §5.1.2 A-fallback).
	req = testQuery(t)
	req.Question[0].Header().Name = "dog.example.com."
	if _, nextRan, err := runCacheLookup(t, store, true, true, req, "dog.example.com.", dns.TypeAAAA); err != nil || !nextRan {
		t.Fatalf("dns64 AAAA: nextRan=%v err=%v, want fall-through", nextRan, err)
	}

	// DNS64 wired + A query → synthesis still applies.
	req = testQuery(t)
	req.Question[0].Header().Name = "dog.example.com."
	if qctx, nextRan, err := runCacheLookup(t, store, true, true, req, "dog.example.com.", dns.TypeA); err != nil || nextRan {
		t.Fatalf("dns64 A: nextRan=%v err=%v, want synthesis", nextRan, err)
	} else if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("dns64 A: served rcode = %v, want NXDOMAIN", qctx.Res)
	}
}

// RFC 8198 §5.3: a miss whose covering NSEC is cached and whose wildcard
// expansion was previously seen for another name is synthesized as a
// validated positive answer without an upstream round trip.
// indexWildcardFixture feeds the cache a covering denial and a prior
// wildcard expansion for example.org (RFC 8198 §5.3 inputs).
func indexWildcardFixture(t *testing.T, store cache.Store) {
	t.Helper()
	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.org.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.org.", Mbox: "hostmaster.example.org.", Serial: 1, Minttl: 900,
	}
	cover := &dns.NSEC{
		Hdr:        dns.Header{Name: "avocado.example.org.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "zucchini.example.org.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
	}
	// Prior validated NXDOMAIN indexes the covering range...
	proof := []dns.RR{cover}
	authority := []dns.RR{
		soa, cover,
		// OrigTTL mirrors the header TTL (RFC 4034 §3.1.4.1, mandatory):
		// the validated-TTL cap (RFC 4035 §5.3.3) keys on it, and a zero
		// OrigTTL would cap the proof to TTL 0.
		&dns.RRSIG{Hdr: dns.Header{Name: cover.Hdr.Name, Class: dns.ClassINET, TTL: 86400}, TypeCovered: dns.TypeNSEC, OrigTTL: 86400},
	}
	store.IndexNegative("cat.example.org.", dns.ClassINET, proof, authority)
	// ...and a prior wildcard expansion for leek feeds the wildcard cache.
	aRec := &dns.A{Hdr: dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300}, Addr: netipMustParse("192.0.2.7")}
	aSig := &dns.RRSIG{Hdr: dns.Header{Name: "leek.example.org.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeA, Labels: 2, OrigTTL: 300}
	store.IndexWildcard("leek.example.org.", dns.ClassINET, []dns.RR{aRec}, []dns.RR{soa, aSig})
}

func TestCacheLookup_SynthesizesWildcardPositive(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	indexWildcardFixture(t, store)

	req := testQuery(t)
	req.Question[0].Header().Name = "banana.example.org."
	qctx, nextRan, err := runCacheLookup(t, store, true, false, req, "banana.example.org.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("next chain invoked despite a synthesizable wildcard expansion")
	}
	// The response is served pre-packed (msg.Data) — unpack to inspect sections.
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeSuccess {
		t.Fatalf("served response = %v, want NOERROR", qctx.Res)
	}
	if err := qctx.Res.Unpack(); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Answer) == 0 {
		t.Fatalf("served response = %v, want a positive wildcard answer", qctx.Res)
	}
	if qctx.Res.Answer[0].Header().Name != "banana.example.org." {
		t.Fatalf("answer owner = %s, want banana.example.org.", qctx.Res.Answer[0].Header().Name)
	}
	if qctx.Result != "hit" {
		t.Fatalf("Result = %q, want hit", qctx.Result)
	}
}

func netipMustParse(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestCacheLookup_SynthesizesWildcardForECSClient pins the serve side of the
// default-configuration fix: the wildcard index holds only general answers,
// so a client whose query carries ECS — every public client under the default
// ecs — is served from it too; gating on "no client ECS" left the
// synthesis unreachable.
func TestCacheLookup_SynthesizesWildcardForECSClient(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	indexWildcardFixture(t, store)

	req := testQuery(t)
	req.Question[0].Header().Name = "banana.example.org."
	nextRan := false
	next := handler.QueryHandlerFunc(func(context.Context, *handler.QueryContext) error {
		nextRan = true
		return nil
	})
	m := (&Stats{store: store}).Wrap((&CacheLookup{store: store, aggressiveNSEC: true}).Wrap(next))
	qctx := initQuestion(&handler.QueryContext{
		Req: req, Qname: "banana.example.org.", Qtype: dns.TypeA, Protocol: "udp",
		ECSOpt: &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: netipMustParse("198.51.100.7").AsSlice()},
	})
	if err := m.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("an ECS client was sent to resolution although the wildcard index holds a general answer")
	}
	if err := qctx.Res.Unpack(); err != nil {
		t.Fatal(err)
	}
	if len(qctx.Res.Answer) == 0 || qctx.Res.Answer[0].Header().Name != "banana.example.org." {
		t.Fatalf("served response = %v, want a synthesized answer for banana.example.org.", qctx.Res)
	}
}

// RFC 8020 NXDOMAIN cut: a cached NXDOMAIN for an ancestor answers the whole
// subtree without resolution — independent of the aggressive_nsec switch and
// of the CD bit (rcode semantics, no DNSSEC angle; RFC 8020 §2/§3).
func TestCacheLookup_NXDOMAINCut(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
	store.Set("nothere.example.com.", dns.TypeA, dns.ClassINET, nil, nil, []dns.RR{soa}, nil, false, dns.RcodeNameError)

	req := testQuery(t)
	req.Question[0].Header().Name = "deep.nothere.example.com."
	qctx, nextRan, err := runCacheLookup(t, store, false, false, req, "deep.nothere.example.com.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("next chain invoked despite the RFC 8020 cut")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("served rcode = %v, want NXDOMAIN", qctx.Res)
	}
	if qctx.Result != "hit" {
		t.Fatalf("Result = %q, want hit", qctx.Result)
	}

	// CD-bit queries get the cut too (it is not a DNSSEC assertion).
	req = testQuery(t)
	req.Question[0].Header().Name = "deep2.nothere.example.com."
	req.CheckingDisabled = true
	if qctx, nextRan, err := runCacheLookup(t, store, false, false, req, "deep2.nothere.example.com.", dns.TypeA); err != nil || nextRan {
		t.Fatalf("CD bit: nextRan=%v err=%v, want the cut", nextRan, err)
	} else if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("CD bit: rcode = %v, want NXDOMAIN", qctx.Res)
	}

	// The cut is also written through the plain cache: an exact repeat is a
	// plain negative-cache hit with no synthesis at all.
	if entry, found, expired := store.Get("deep.nothere.example.com.", dns.TypeA, dns.ClassINET, nil); !found || expired {
		t.Fatalf("cut NXDOMAIN not persisted: found=%v expired=%v", found, expired)
	} else {
		entry.ReleaseOffsets()
	}
}

// Siblings of the denied name are not cut (RFC 8020 §2 first-query example:
// bar.foo.example NXDOMAIN says nothing about baz.foo.example).
func TestCacheLookup_NXDOMAINCut_SiblingResolves(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
	store.Set("bar.foo.example.com.", dns.TypeA, dns.ClassINET, nil, nil, []dns.RR{soa}, nil, false, dns.RcodeNameError)

	req := testQuery(t)
	req.Question[0].Header().Name = "baz.foo.example.com."
	if _, nextRan, err := runCacheLookup(t, store, false, false, req, "baz.foo.example.com.", dns.TypeA); err != nil || !nextRan {
		t.Fatalf("sibling: nextRan=%v err=%v, want normal resolution", nextRan, err)
	}
}

// cutProofFixture caches a VALIDATED NXDOMAIN with its NSEC denial proof the
// way StoreIfCacheable does for a signed zone: SOA + NSEC + covering RRSIG
// in the authority, validated=true.
func cutProofFixture(t *testing.T, store cache.Store) {
	t.Helper()
	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: "apple.example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "zebra.example.com.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
	}
	rrsig := &dns.RRSIG{Hdr: dns.Header{Name: "apple.example.com.", Class: dns.ClassINET, TTL: 86400}, TypeCovered: dns.TypeNSEC}
	store.Set("gone.example.com.", dns.TypeA, dns.ClassINET, nil, nil,
		[]dns.RR{soa, nsec, rrsig}, nil, true, dns.RcodeNameError)
}

// RFC 8020 §2 + RFC 6840 §5.8 (F1/F3): a cut backed by a validated ancestor
// denial must carry the NSEC proof to DO=1 clients and be cached as a
// validated entry — the AD=1 assertion is backed by a signature-verified
// proof.
func TestCacheLookup_NXDOMAINCut_ProofCarriedAndValidated(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()
	cutProofFixture(t, store)

	req := testQuery(t)
	req.Question[0].Header().Name = "deep.gone.example.com."
	req.Security = true // DO=1 client
	qctx, nextRan, err := runCacheLookup(t, store, false, false, req, "deep.gone.example.com.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("next chain invoked despite the RFC 8020 cut")
	}
	if qctx.Res == nil {
		t.Fatal("no response served")
	}
	// F1: a proof-backed cut IS validated — the AD assertion is legitimate.
	// Read the struct AD BEFORE Unpack(): the cached wire never carries AD
	// (buildFromPrePacked applies the gated decision as a struct field, and
	// the production UnpackPrePackedForModify re-derives sections while
	// preserving it).
	ad := qctx.Res.AuthenticatedData
	// Unpack to inspect the served sections (the proof rides the wire).
	if err := qctx.Res.Unpack(); err != nil {
		t.Fatal(err)
	}
	foundSOA, foundProof := false, false
	for _, rr := range qctx.Res.Ns {
		switch dns.RRToType(rr) {
		case dns.TypeSOA:
			foundSOA = true
		case dns.TypeNSEC, dns.TypeRRSIG:
			foundProof = true // RFC 8020 §2: the denial proof MUST be returned to DO=1 clients
		}
	}
	if !foundSOA || !foundProof {
		t.Fatalf("authority = %v, want SOA + NSEC/RRSIG proof (RFC 8020 §2)", qctx.Res.Ns)
	}
	if !ad {
		t.Error("validated RFC 8020 cut must assert AD to a DO=1 client (RFC 6840 §5.8)")
	}
	// The synthesized entry persisted as validated — the plain hit path
	// inherits the proof-backed AD eligibility.
	if entry, found, expired := store.Get("deep.gone.example.com.", dns.TypeA, dns.ClassINET, nil); !found || expired {
		t.Fatalf("cut NXDOMAIN not persisted: found=%v expired=%v", found, expired)
	} else if !entry.Validated {
		t.Error("proof-backed cut entry must be cached with Validated=true")
	} else {
		entry.ReleaseOffsets()
	}
}

// F1: an UNVALIDATED rcode-semantics cut (plain NXDOMAIN, no cryptographic
// validation) serves SOA only — no proof, no AD assertion — and is cached
// with Validated=false.
func TestCacheLookup_NXDOMAINCut_UnvalidatedServesSOAOnly(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	soa := &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
	nsec := &dns.NSEC{
		Hdr:        dns.Header{Name: "apple.example.com.", Class: dns.ClassINET, TTL: 86400},
		NextDomain: "zebra.example.com.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeRRSIG},
	}
	// A negative response carrying NSEC records but NOT validated (e.g. an
	// insecure delegation): the unproven NSEC must not feed the cut's proof.
	store.Set("plain.example.com.", dns.TypeA, dns.ClassINET, nil, nil,
		[]dns.RR{soa, nsec}, nil, false, dns.RcodeNameError)

	req := testQuery(t)
	req.Question[0].Header().Name = "deep.plain.example.com."
	req.Security = true
	qctx, nextRan, err := runCacheLookup(t, store, false, false, req, "deep.plain.example.com.", dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if nextRan {
		t.Fatal("next chain invoked despite the RFC 8020 cut")
	}
	ad := qctx.Res.AuthenticatedData // struct AD — see the validated-cut test
	if err := qctx.Res.Unpack(); err != nil {
		t.Fatal(err)
	}
	for _, rr := range qctx.Res.Ns {
		if rrt := dns.RRToType(rr); rrt == dns.TypeNSEC || rrt == dns.TypeRRSIG {
			t.Errorf("unvalidated cut leaked denial record %s — no proof was validated", dns.TypeToString[rrt])
		}
	}
	if ad {
		t.Error("unvalidated cut must NOT assert AD (RFC 6840 §5.8, F1)")
	}
	if entry, found, expired := store.Get("deep.plain.example.com.", dns.TypeA, dns.ClassINET, nil); !found || expired {
		t.Fatalf("cut NXDOMAIN not persisted: found=%v expired=%v", found, expired)
	} else if entry.Validated {
		t.Error("unvalidated cut entry must be cached with Validated=false")
	} else {
		entry.ReleaseOffsets()
	}
}

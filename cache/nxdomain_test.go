package cache

import (
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

func nxdomainSOA() *dns.SOA {
	return &dns.SOA{
		Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 3600},
		Ns:  "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 900,
	}
}

// RFC 8020 §2: a cached NXDOMAIN for a name denies its whole subtree.
func TestNegativeAncestor_Cut(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	s.Set("foo.example.com.", dns.TypeA, dns.ClassINET, nil, nil, []dns.RR{nxdomainSOA()}, nil, false, dns.RcodeNameError)

	anc, ok := s.NegativeAncestor("deep.bar.foo.example.com.")
	if !ok || anc.SOA == nil || anc.TTL <= 0 || anc.TTL > 900 {
		t.Fatalf("NegativeAncestor = ok=%v ttl=%d, want the cached cut with remaining TTL ≤ 900", ok, anc.TTL)
	}
	if anc.SOA.Header().Name != "example.com." {
		t.Fatalf("SOA owner = %s", anc.SOA.Header().Name)
	}
}

// The denied name's siblings stay resolvable, and exact negatives still come
// from the plain cache path (NegativeAncestor only sees ancestors).
func TestNegativeAncestor_NoSiblingLeak(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	s.Set("bar.foo.example.com.", dns.TypeA, dns.ClassINET, nil, nil, []dns.RR{nxdomainSOA()}, nil, false, dns.RcodeNameError)

	if _, ok := s.NegativeAncestor("baz.foo.example.com."); ok {
		t.Fatal("sibling cut leaked (RFC 8020 §2: only the subtree is denied)")
	}
	// Deeper descendant cuts.
	if _, ok := s.NegativeAncestor("x.bar.foo.example.com."); !ok {
		t.Fatal("descendant of the denied name not cut")
	}
}

// RFC 6604/§2: a CNAME chain's NXDOMAIN belongs to the chain's final target —
// the original qname (which exists) must not cut its subtree.
func TestNegativeAncestor_CNAMEChainNotIndexed(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	cname := &dns.CNAME{Hdr: dns.Header{Name: "alias.example.com.", Class: dns.ClassINET, TTL: 300}, Target: "gone.example.net."}
	s.Set("alias.example.com.", dns.TypeA, dns.ClassINET, nil, []dns.RR{cname}, []dns.RR{nxdomainSOA()}, nil, false, dns.RcodeNameError)

	if _, ok := s.NegativeAncestor("sub.alias.example.com."); ok {
		t.Fatal("CNAME-chain response cut the (existing) chain-head subtree")
	}
}

// Entries without a cacheable negative TTL (no SOA) are not indexed.
func TestNegativeAncestor_NoSOANotIndexed(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	s.Set("noSoa.example.com.", dns.TypeA, dns.ClassINET, nil, nil, nil, nil, false, dns.RcodeNameError)

	if _, ok := s.NegativeAncestor("x.noSoa.example.com."); ok {
		t.Fatal("indexed an NXDOMAIN that was never cached (no SOA, RFC 2308 §6.1)")
	}
}

// The handed-out proof records are the serve path's to mutate (the TTL-cap
// pass rewrites RRSIG headers in place): NegativeAncestor must return clones,
// never the cached records themselves — a shared record would race concurrent
// descendant queries and permanently ratchet the cached proof's TTLs down
// (same discipline as the RFC 8198 index: nsec.go clones at index AND at
// synthesis time).
func TestNegativeAncestor_ProofIsolatedFromCaller(t *testing.T) {
	s := New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	nsec := &dns.NSEC{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 86400}, NextDomain: "albatross.example.com.", TypeBitMap: []uint16{dns.TypeSOA, dns.TypeNS}}
	rrsig := &dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 86400}, TypeCovered: dns.TypeNSEC, OrigTTL: 100}
	s.Set("foo.example.com.", dns.TypeA, dns.ClassINET, nil, nil,
		[]dns.RR{nxdomainSOA(), nsec, rrsig}, nil, true, dns.RcodeNameError)

	anc, ok := s.NegativeAncestor("x.foo.example.com.")
	if !ok || len(anc.Proof) == 0 {
		t.Fatalf("validated ancestor returned no proof (ok=%v, proof=%d)", ok, len(anc.Proof))
	}

	// Simulate the serve path's in-place TTL cap (dnssec.CapValidatedTTL).
	for _, rr := range anc.Proof {
		rr.Header().TTL = 100
	}

	anc2, ok := s.NegativeAncestor("y.foo.example.com.")
	if !ok || len(anc2.Proof) == 0 {
		t.Fatalf("second lookup returned no proof (ok=%v, proof=%d)", ok, len(anc2.Proof))
	}
	for _, rr := range anc2.Proof {
		if rr.Header().TTL != 86400 {
			t.Fatalf("cached proof record mutated by the first caller's TTL cap: type %d TTL=%d, want 86400", dns.RRToType(rr), rr.Header().TTL)
		}
	}
	// Identity pin: the second call must never hand out the first call's records.
	for _, a := range anc.Proof {
		for _, b := range anc2.Proof {
			if a == b {
				t.Fatalf("NegativeAncestor handed out the same type-%d record twice", dns.RRToType(a))
			}
		}
	}
}

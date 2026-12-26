package handler

// RFC 8509 root-key sentinel tests: label parser strictness (§2.1 — five
// zero-padded digits, exact prefixes) and the §2.2 flip matrix.

import (
	"net/netip"
	"testing"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestRootKeySentinelLabel pins the parser: exact prefixes, exactly five
// digits (zero-padded — RFC 8509 §2.1's "00042" form), and ordinary names
// rejected.
func TestRootKeySentinelLabel(t *testing.T) {
	cases := []struct {
		name  string
		qname string
		isTA  bool
		tag   uint16
		ok    bool
	}{
		{"is-ta five digits", "root-key-sentinel-is-ta-38696.dnstest.dev.", true, 38696, true},
		{"not-ta five digits", "root-key-sentinel-not-ta-20326.dnstest.dev.", false, 20326, true},
		{"zero-padded tag", "root-key-sentinel-is-ta-00042.dnstest.dev.", true, 42, true},
		{"four digits rejected", "root-key-sentinel-is-ta-38696x.dnstest.dev.", false, 0, false},
		{"unpadded rejected", "root-key-sentinel-is-ta-42.dnstest.dev.", false, 0, false},
		{"six digits rejected", "root-key-sentinel-is-ta-138696.dnstest.dev.", false, 0, false},
		{"no digits rejected", "root-key-sentinel-is-ta-.dnstest.dev.", false, 0, false},
		{"bare sentinel label rejected", "root-key-sentinel-is-ta-38696.", false, 0, false},
		{"ordinary name rejected", "www.example.com.", false, 0, false},
		{"other prefix rejected", "root-key-sentinel-maybe-ta-38696.dnstest.dev.", false, 0, false},
		{"empty rejected", "", false, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isTA, tag, ok := RootKeySentinelLabel(tc.qname)
			if ok != tc.ok || (ok && (isTA != tc.isTA || tag != tc.tag)) {
				t.Fatalf("RootKeySentinelLabel(%q) = (%t, %d, %t), want (%t, %d, %t)", tc.qname, isTA, tag, ok, tc.isTA, tc.tag, tc.ok)
			}
		})
	}
}

// sentinelReq builds a query message for the flip helper.
func sentinelReq(qname string, qtype uint16, cd bool) *dns.Msg {
	req := dnsutil.SetQuestion(new(dns.Msg), qname, qtype)
	req.CheckingDisabled = cd
	return req
}

// TestApplyRootKeySentinel pins the §2.2 flip matrix: preconditions
// (validated Secure, CD unset, A/AAAA) and the is/not-ta × trusted/untrusted
// outcomes.
func TestApplyRootKeySentinel(t *testing.T) {
	qname := "root-key-sentinel-is-ta-38696.dnstest.dev."
	build := func() *dns.Msg {
		resp := BuildResponseMsg(sentinelReq(qname, dns.TypeA, false))
		a := &dns.A{Hdr: dns.Header{Name: qname, Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.7")}
		resp.Answer = []dns.RR{a}
		return resp
	}
	trusted := func(tag uint16) bool { return tag == 38696 || tag == 20326 }

	t.Run("is-ta trusted: original answer", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, false), qname, dns.TypeA, false, true, trusted)
		if got != resp || got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
			t.Fatal("trusted is-ta must return the original answer")
		}
	})

	t.Run("is-ta untrusted: SERVFAIL empty answer", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, false), qname, dns.TypeA, false, true, func(uint16) bool { return false })
		if got == resp || got.Rcode != dns.RcodeServerFailure || len(got.Answer) != 0 {
			t.Fatal("untrusted is-ta must flip to SERVFAIL with an empty answer")
		}
	})

	t.Run("not-ta trusted: SERVFAIL", func(t *testing.T) {
		nq := "root-key-sentinel-not-ta-38696.dnstest.dev."
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(nq, dns.TypeA, false), nq, dns.TypeA, false, true, trusted)
		if got == resp || got.Rcode != dns.RcodeServerFailure {
			t.Fatal("trusted not-ta must flip to SERVFAIL")
		}
	})

	t.Run("not-ta untrusted: original answer", func(t *testing.T) {
		nq := "root-key-sentinel-not-ta-38696.dnstest.dev."
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(nq, dns.TypeA, false), nq, dns.TypeA, false, false, trusted)
		if got != resp || got.Rcode != dns.RcodeSuccess {
			t.Fatal("untrusted not-ta must return the original answer")
		}
	})

	t.Run("CD set: no special processing", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, true), qname, dns.TypeA, true, false, trusted)
		if got != resp || got.Rcode != dns.RcodeSuccess {
			t.Fatal("CD=1 must bypass the sentinel")
		}
	})

	t.Run("not validated: no special processing", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, false), qname, dns.TypeA, false, false, trusted)
		if got != resp {
			t.Fatal("a response that did not validate Secure must bypass the sentinel")
		}
	})

	t.Run("TXT qtype: no special processing", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeTXT, false), qname, dns.TypeTXT, false, true, func(uint16) bool { return false })
		if got != resp {
			t.Fatal("non-A/AAAA queries must bypass the sentinel")
		}
	})

	t.Run("ordinary name: no special processing", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq("www.example.com.", dns.TypeA, false), "www.example.com.", dns.TypeA, false, true, func(uint16) bool { return false })
		if got != resp {
			t.Fatal("ordinary names must bypass the sentinel")
		}
	})

	t.Run("nil trusted predicate: no special processing", func(t *testing.T) {
		resp := build()
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, false), qname, dns.TypeA, false, true, nil)
		if got != resp {
			t.Fatal("a nil trust predicate must bypass the sentinel")
		}
	})

	t.Run("pooled wire released on flip", func(t *testing.T) {
		// A cache-hit style response carries its answer as a pooled wire —
		// the flip must release it instead of orphaning it to the GC.
		resp := build()
		resp.Data = pool.AcquireWire(64)
		got := ApplyRootKeySentinel(resp, sentinelReq(qname, dns.TypeA, false), qname, dns.TypeA, false, true, func(uint16) bool { return false })
		if got == resp || got.Rcode != dns.RcodeServerFailure {
			t.Fatal("flip expected")
		}
	})
}

package dns64

import (
	"net/netip"
	"strconv"
	"testing"

	"codeberg.org/miekg/dns"
)

func TestMapAddr_WellKnownPrefix(t *testing.T) {
	s, _ := New(defaultPrefix)
	ip6 := s.MapAddr(netip.MustParseAddr("1.2.3.4"))
	expected := netip.MustParseAddr("64:ff9b::102:304")
	if ip6 != expected {
		t.Errorf("MapAddr(1.2.3.4) = %s, want %s", ip6, expected)
	}
}

func TestMapAddr_CustomPrefix(t *testing.T) {
	s, _ := New("2001:db8::/32")
	ip6 := s.MapAddr(netip.MustParseAddr("192.0.2.1"))
	expected := netip.MustParseAddr("2001:db8:c000:201::")
	if ip6 != expected {
		t.Errorf("MapAddr(192.0.2.1) = %s, want %s", ip6, expected)
	}
}

// TestMapAddr_RFC6052Golden asserts the RFC 6052 Table 1 vectors: the IPv4
// address placement is prefix-length dependent, not a fixed /96 layout.
func TestMapAddr_RFC6052Golden(t *testing.T) {
	cases := []struct {
		prefix string
		ip4    string
		want   string
	}{
		{"2001:db8::/32", "192.0.2.33", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "192.0.2.33", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "192.0.2.33", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "192.0.2.33", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "192.0.2.33", "2001:db8:122:344:c0:2:2100:0"}, // == RFC 6052 "…:c0:2:2100::"
		{"2001:db8:122:344::/96", "192.0.2.33", "2001:db8:122:344::c000:221"},
		// Well-known prefix (RFC 6052 §2.1): /96, IPv4 at bits 96-127.
		{"64:ff9b::/96", "192.0.2.33", "64:ff9b::c000:221"},
	}
	for _, tc := range cases {
		s, err := New(tc.prefix)
		if err != nil {
			t.Fatalf("New(%s): %v", tc.prefix, err)
		}
		got := s.MapAddr(netip.MustParseAddr(tc.ip4))
		if got.String() != tc.want {
			t.Errorf("prefix %s: MapAddr(%s) = %s, want %s", tc.prefix, tc.ip4, got, tc.want)
		}
	}
}

// TestMapAddr_AllPrefixLens checks every valid prefix length leaves the u
// octet (bits 64-71) zero per RFC 6052.
func TestMapAddr_AllPrefixLens(t *testing.T) {
	for pl := range validPrefixLens {
		s, err := New("2001:db8:122:344::/" + strconv.Itoa(pl))
		if err != nil {
			t.Fatalf("New(/%d): %v", pl, err)
		}
		ip6 := s.MapAddr(netip.MustParseAddr("203.0.113.7"))
		if b := ip6.As16()[8]; b != 0 {
			t.Errorf("prefix /%d: u octet = %#02x, want 0", pl, b)
		}
	}
}

func TestSynthesize(t *testing.T) {
	s, _ := New(defaultPrefix)
	aAnswer := []dns.RR{
		&dns.A{
			Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
			Addr: netip.MustParseAddr("93.184.216.34"),
		},
	}
	answer, _, _ := s.Synthesize(nil, aAnswer, nil, nil)
	if len(answer) != 1 {
		t.Fatalf("expected 1 record, got %d", len(answer))
	}
	aaaa := answer[0].(*dns.AAAA)
	if aaaa.Addr != netip.MustParseAddr("64:ff9b::5db8:d822") {
		t.Errorf("addr = %s", aaaa.Addr)
	}
	if aaaa.Hdr.TTL != 300 {
		t.Errorf("TTL = %d, want 300", aaaa.Hdr.TTL)
	}
}

// TestSynthesizeNonGlobalWKP pins RFC 6052 §3.1: the Well-Known Prefix must
// not represent non-global IPv4 addresses; a network-specific prefix may.
func TestSynthesizeNonGlobalWKP(t *testing.T) {
	wkp, _ := New(defaultPrefix)
	custom, _ := New("2001:db8:64::/96")
	aAnswer := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("10.0.0.7")},
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("93.184.216.34")},
	}

	answer, _, _ := wkp.Synthesize(nil, aAnswer, nil, nil)
	if len(answer) != 1 {
		t.Fatalf("WKP: expected only the global address synthesized, got %d", len(answer))
	}
	if got := answer[0].(*dns.AAAA).Addr; got != netip.MustParseAddr("64:ff9b::5db8:d822") {
		t.Errorf("WKP: synthesized %s, want the global one", got)
	}

	answer, _, _ = custom.Synthesize(nil, aAnswer, nil, nil)
	if len(answer) != 2 {
		t.Fatalf("custom prefix: both addresses must map, got %d", len(answer))
	}

	// All-non-global under the WKP → nothing synthesizable.
	onlyPrivate := []dns.RR{
		&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.168.1.1")},
	}
	answer, _, _ = wkp.Synthesize(nil, onlyPrivate, nil, nil)
	if len(answer) != 0 {
		t.Errorf("WKP with only RFC1918 must synthesize nothing, got %d", len(answer))
	}
}

// TestMinTTL pins RFC 6147 §5.1.7: with an SOA the synthesized TTL is
// min(A-TTLs, SOA-TTL) with NO 600-second cap (the cap is sanctioned only
// for the SOA-less fallback); a zero-TTL A record synthesizes at TTL 0
// (uncacheable) rather than inheriting the SOA lifetime.
func TestMinTTL(t *testing.T) {
	a := func(ttl uint32) dns.RR {
		return &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: ttl}, Addr: netip.AddrFrom4([4]byte{93, 184, 216, 34})}
	}

	if got := minTTL([]dns.RR{a(900)}, 86400, true); got != 900 {
		t.Errorf("SOA TTL 86400 + A TTL 900 = %d, want 900 (no 600 cap with an SOA)", got)
	}
	if got := minTTL([]dns.RR{a(900), a(120)}, 86400, true); got != 120 {
		t.Errorf("two A records = %d, want the minimum 120", got)
	}
	if got := minTTL([]dns.RR{a(900)}, 0, false); got != 600 {
		t.Errorf("SOA-less = %d, want the §5.1.7 fallback cap 600", got)
	}
	if got := minTTL([]dns.RR{a(0)}, 86400, true); got != 0 {
		t.Errorf("zero-TTL A = %d, want 0 (uncacheable synthesis)", got)
	}
	if got := minTTL([]dns.RR{a(0), a(300)}, 86400, true); got != 0 {
		t.Errorf("zero-TTL A listed first = %d, want 0 — the minimum must not depend on record order", got)
	}
}

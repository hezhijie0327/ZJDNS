package cache

import (
	"net/netip"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// Entry.WireRcode / WireAuthoritative read the rcode and AA bit from a
// pre-packed entry wire (extended rcodes via the OPT TTL high byte,
// RFC 6891 §6.1.3).

func TestEntryRcode_ExtendedRcode(t *testing.T) {
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, "example.com.", dns.TypeA)
	msg.Rcode = dns.RcodeBadVers // 16 — extended rcode
	msg.UDPSize = 1232
	msg.Pseudo = append(msg.Pseudo, &dns.PADDING{}) // force OPT at pack
	if err := msg.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	entry := &Entry{ResponseWire: msg.Data}
	if got := entry.WireRcode(); got != dns.RcodeBadVers {
		t.Errorf("entryRcode = %d, want %d (extended rcode via OPT)", got, dns.RcodeBadVers)
	}
}

func TestEntryRcode_LowRcode(t *testing.T) {
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, "example.com.", dns.TypeA)
	msg.Rcode = dns.RcodeNameError // 3 — fits the header nibble
	if err := msg.Pack(); err != nil {
		t.Fatalf("pack: %v", err)
	}
	entry := &Entry{ResponseWire: msg.Data}
	if got := entry.WireRcode(); got != dns.RcodeNameError {
		t.Errorf("entryRcode = %d, want %d", got, dns.RcodeNameError)
	}
}

func TestEntryRcode_ShortWire(t *testing.T) {
	if got := (&Entry{}).WireRcode(); got != 0 {
		t.Errorf("entryRcode on empty wire = %d, want 0", got)
	}
}

// TestCacheTTL_MSBSetPositive pins RFC 8767 §4 (reversing RFC 2181 §8): a
// TTL with the high-order bit set is positive — the entry stays cacheable at
// the DefaultMaxCacheableTTL cap instead of being dropped as uncacheable.
func TestCacheTTL_MSBSetPositive(t *testing.T) {
	const msb = 1 << 31
	a := func(ttl uint32) dns.RR {
		return &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: ttl}, Addr: netip.AddrFrom4([4]byte{93, 184, 216, 34})}
	}
	if got := cacheTTL([]dns.RR{a(msb | 300)}, nil, nil); got != config.DefaultMaxCacheableTTL {
		t.Errorf("MSB-set TTL cached for %d, want the %d cap", got, config.DefaultMaxCacheableTTL)
	}
	if got := cacheTTL([]dns.RR{a(msb | 300), a(120)}, nil, nil); got != 120 {
		t.Errorf("MSB-set TTL beside a 120 record = %d, want 120 (the RRset minimum)", got)
	}
	if got := cacheTTL([]dns.RR{a(msb | 300), a(0)}, nil, nil); got != 0 {
		t.Errorf("MSB-set TTL beside a zero record = %d, want 0 (uncacheable)", got)
	}
}

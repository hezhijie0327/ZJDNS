package cache

import (
	"net/netip"
	"testing"
	"zjdns/config"
)

// hostileQname hides a second, shorter name behind an embedded NUL: a
// canonical qname may carry any octet (RFC 1035 §3.1), so a name under an
// attacker's zone can start with "victim.example." and still be a different,
// attacker-owned name.
const hostileQname = "victim.example.\x00\x00\x01\x00\x01\x00\x00x.attacker.example."

// TestCacheKeyRoundTrip covers every ECS shape; the hostile name must decode
// to itself, never to the shorter name it contains.
func TestCacheKeyRoundTrip(t *testing.T) {
	cases := []cacheKey{
		{qname: "example.com.", qtype: 1, qclass: 1},
		{qname: "example.com.", qtype: 28, qclass: 1, ecsLen: 4, ecsPref: 24, ecsAddr: [16]byte{203, 0, 113, 0}},
		{qname: "example.com.", qtype: 1, qclass: 1, ecsLen: 16, ecsPref: 56, ecsAddr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1}},
		{qname: hostileQname, qtype: 255, qclass: 1},
	}
	for _, want := range cases {
		got, ok := decodeCacheKey(want.encode())
		if !ok || got != want {
			t.Errorf("round trip of %+v = %+v, ok=%t", want, got, ok)
		}
	}
}

// TestSetECS_Scope pins the key side of the ecs.ipv4_prefix /
// ipv6_prefix knob: the key granularity is the published maximum cacheable
// prefix (RFC 7871 §7.1.1) — the same pair the outbound query is clamped to
// — and a /0 option is the no-ECS key, never a second "address with prefix
// 0" variant that no lookup builds.
func TestSetECS_Scope(t *testing.T) {
	v4, v6 := config.ECSScope()
	t.Cleanup(func() { config.SetECSScope(config.ECSConfig{IPv4Prefix: int(v4), IPv6Prefix: int(v6)}) })

	noECS := cacheKey{qname: "example.com.", qtype: 1, qclass: 1}
	var k cacheKey
	k.qname, k.qtype, k.qclass = "example.com.", 1, 1
	k.setECS(&config.ECSOption{Address: netip.MustParseAddr("203.0.113.77").AsSlice(), SourcePrefix: 0})
	if k != noECS {
		t.Errorf("a /0 option keyed as %+v — want the no-ECS key", k)
	}

	// Default scope: a /32 client collapses to /24.
	k.setECS(&config.ECSOption{Address: netip.MustParseAddr("203.0.113.77").AsSlice(), SourcePrefix: 32})
	if k.ecsLen != 4 || k.ecsPref != 24 || k.ecsAddr != [16]byte{203, 0, 113, 0} {
		t.Errorf("default-scope /32 client keyed as len=%d pref=%d addr=%v — want /24 masked", k.ecsLen, k.ecsPref, k.ecsAddr[:4])
	}

	// Configured scope /32, /64: full client precision is kept and a /48
	// client option is never widened.
	config.SetECSScope(config.ECSConfig{IPv4Prefix: 32, IPv6Prefix: 64})
	k.setECS(&config.ECSOption{Address: netip.MustParseAddr("203.0.113.77").AsSlice(), SourcePrefix: 32})
	if k.ecsPref != 32 || k.ecsAddr != [16]byte{203, 0, 113, 77} {
		t.Errorf("/32-scope client keyed as pref=%d addr=%v — want /32 unmasked", k.ecsPref, k.ecsAddr[:4])
	}
	k.setECS(&config.ECSOption{Address: netip.MustParseAddr("2001:db8:1:2:3:4:5:6").AsSlice(), SourcePrefix: 128})
	if k.ecsLen != 16 || k.ecsPref != 64 {
		t.Errorf("/128 client keyed as len=%d pref=%d — want /64", k.ecsLen, k.ecsPref)
	}
	k.setECS(&config.ECSOption{Address: netip.MustParseAddr("2001:db8::").AsSlice(), SourcePrefix: 48})
	if k.ecsPref != 48 {
		t.Errorf("/48 client keyed as pref=%d — want /48 (the shorter of the two)", k.ecsPref)
	}
}

// TestDecodeCacheKeyForeign pins every rejected shape: the NUL-terminated
// layout written before the length prefix (under it the hostile name decoded
// to "victim.example." with the attacker's chosen type), and truncated keys.
func TestDecodeCacheKeyForeign(t *testing.T) {
	for _, s := range []string{
		"example.com.\x00\x00\x01\x00\x01\x00\x00",
		hostileQname + "\x00\x00\x01\x00\x01\x00\x00",
		"",
		"\x00\x0bexample.com.\x00\x01\x00\x01", // truncated tail
		"\x00\x00\x00\x01\x00\x01\x00\x00",     // empty name
		"\x00\x0bexample.com.\x00\x01\x00\x01\x05", // unknown address length
	} {
		if k, ok := decodeCacheKey(s); ok {
			t.Errorf("decodeCacheKey(%q) = %+v, want foreign", s, k)
		}
	}
}

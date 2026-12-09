package config

import (
	"encoding/json"
	"net/netip"
	"testing"
)

// TestRelayPortJSON pins the port entry forms: a JSON number, its string
// form, and the inclusive "lo-hi" range — with out-of-range and inverted
// entries rejected at decode.
func TestRelayPortJSON(t *testing.T) {
	for _, tc := range []struct {
		in  string
		lo  uint16
		hi  uint16
		err bool
	}{
		{in: `443`, lo: 443, hi: 443},
		{in: `"443"`, lo: 443, hi: 443},
		{in: `"1000-2000"`, lo: 1000, hi: 2000},
		{in: `"1-65535"`, lo: 1, hi: 65535},
		{in: `0`, err: true},
		{in: `65536`, err: true},
		{in: `"0-65535"`, err: true},
		{in: `"2000-1000"`, err: true},
		{in: `"abc"`, err: true},
		{in: `"10-20-30"`, err: true},
	} {
		var p RelayPort
		err := json.Unmarshal([]byte(tc.in), &p)
		if tc.err {
			if err == nil {
				t.Errorf("Unmarshal(%s): want error, got %v", tc.in, p)
			}
			continue
		}
		if err != nil {
			t.Errorf("Unmarshal(%s): %v", tc.in, err)
			continue
		}
		if p.Lo != tc.lo || p.Hi != tc.hi {
			t.Errorf("Unmarshal(%s) = {%d,%d}, want {%d,%d}", tc.in, p.Lo, p.Hi, tc.lo, tc.hi)
		}
	}
}

// TestRelayPolicyCompile pins the shared compile step both relay roles
// consume: nil handling, entry validation on every list, and the CIDR
// mask.
func TestRelayPolicyCompile(t *testing.T) {
	if c, err := (*RelayPolicy)(nil).Compile(); c != nil || err != nil {
		t.Fatalf("nil policy: want (nil, nil), got (%v, %v)", c, err)
	}
	for _, ports := range [][]RelayPort{{{Lo: 0, Hi: 0}}, {{Lo: 443, Hi: 0}}} {
		p := &RelayPolicy{Ports: &RelayPorts{Allow: ports}}
		if _, err := p.Compile(); err == nil {
			t.Errorf("ports.allow %v: want a port-range error, got nil", ports)
		}
	}
	if _, err := (&RelayPolicy{Ports: &RelayPorts{Deny: []RelayPort{{Lo: 53, Hi: 1}}}}).Compile(); err == nil {
		t.Error("ports.deny inverted range: want error, got nil")
	}
	if _, err := (&RelayPolicy{Addresses: &RelayAddresses{Allow: []string{"not-an-ip"}}}).Compile(); err == nil {
		t.Error("addresses.allow invalid entry: want error, got nil")
	}
	if _, err := (&RelayPolicy{Addresses: &RelayAddresses{Deny: []string{"not-an-ip"}}}).Compile(); err == nil {
		t.Error("addresses.deny invalid entry: want error, got nil")
	}
}

// TestCompiledRelayPolicyGates pins the two gate methods' semantics — the
// ACL's conflict model (allow wins) over the relay's own fail-closed
// default posture: an allow entry admits its addresses/ports outright
// (private, loopback, CGN and the other §10.3 special-use ranges
// included) and wins over deny; deny shapes the default posture; a
// non-empty allow list default-denies unlisted entries; the unlisted
// default stays public global unicast only, 443 only.
func TestCompiledRelayPolicyGates(t *testing.T) {
	compile := func(t *testing.T, p *RelayPolicy) *CompiledRelayPolicy {
		t.Helper()
		c, err := p.Compile()
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		return c
	}
	port := func(n uint16) RelayPort { return RelayPort{Lo: n, Hi: n} }
	loopback := netip.MustParseAddr("127.0.0.1")
	lab := netip.MustParseAddr("10.1.2.3")
	doc := netip.MustParseAddr("192.0.2.1")
	cgn := netip.MustParseAddr("100.100.100.100")
	world := netip.MustParseAddr("93.184.216.34")

	// Default posture: public global unicast only, 443 only.
	def := compile(t, &RelayPolicy{})
	if def.CheckAddress(world) != nil {
		t.Error("default posture: a public target must pass")
	}
	if def.CheckAddress(loopback) == nil || def.CheckAddress(lab) == nil || def.CheckAddress(doc) == nil || def.CheckAddress(cgn) == nil {
		t.Error("default posture: loopback, RFC 1918 and §10.3 targets must be rejected")
	}
	if !def.PortAllowed(443) || def.PortAllowed(8443) {
		t.Error("default ports: want 443 only (fail-closed)")
	}

	// Allow wins: a listed prefix admits its addresses outright — private,
	// loopback, CGN and the §10.3 documentation ranges included (an
	// explicit allow entry IS the explicit risk acceptance); a non-empty
	// list default-denies unlisted addresses.
	labNet := compile(t, &RelayPolicy{Addresses: &RelayAddresses{
		Allow: []string{"127.0.0.0/8", "10.0.0.0/8", "192.0.2.0/24", "100.64.0.0/10"},
	}})
	for name, ip := range map[string]netip.Addr{
		"loopback": loopback, "rfc1918": lab, "documentation": doc, "cgn": cgn,
	} {
		if labNet.CheckAddress(ip) != nil {
			t.Errorf("allow list must admit the listed %s prefix", name)
		}
	}
	if labNet.CheckAddress(netip.MustParseAddr("11.0.0.1")) == nil {
		t.Error("non-empty allow list must default-deny unlisted addresses")
	}
	if !labNet.PortAllowed(443) || labNet.PortAllowed(20000) {
		t.Error("address allowlist must not touch the port gate")
	}

	// Allow wins over deny in the same list pair (ACL exception model):
	// carve the allowed exception out of a denied range.
	both := compile(t, &RelayPolicy{
		Addresses: &RelayAddresses{Allow: []string{"10.1.2.3"}, Deny: []string{"10.0.0.0/8"}},
		Ports:     &RelayPorts{Allow: []RelayPort{port(443), port(8080)}, Deny: []RelayPort{port(8080)}},
	})
	if both.CheckAddress(lab) != nil {
		t.Error("addresses.allow must win over addresses.deny (ACL allow-wins)")
	}
	if both.CheckAddress(netip.MustParseAddr("10.9.9.9")) == nil {
		t.Error("deny entry must refuse the rest of the range under the default posture")
	}
	if !both.PortAllowed(8080) {
		t.Error("ports.allow must win over ports.deny (ACL allow-wins)")
	}

	// Deny shapes the default posture: 443 denied, no allow entries.
	denyOnly := compile(t, &RelayPolicy{
		Addresses: &RelayAddresses{Deny: []string{"198.51.100.0/24"}},
		Ports:     &RelayPorts{Deny: []RelayPort{port(443)}},
	})
	if denyOnly.CheckAddress(netip.MustParseAddr("198.51.100.7")) == nil {
		t.Error("deny entry must refuse its range")
	}
	if denyOnly.CheckAddress(world) != nil {
		t.Error("deny entries must not widen the default posture")
	}
	if denyOnly.PortAllowed(443) {
		t.Error("ports.deny must refuse the default 443")
	}

	// Range entries admit exactly the range; an allow entry covering a
	// denied sub-range wins over it (ACL allow-wins) — carve exceptions
	// inside the allow list instead.  The widest legal entry ("1-65535")
	// opens every port deliberately.
	ranged := compile(t, &RelayPolicy{Ports: &RelayPorts{
		Allow: []RelayPort{{Lo: 1000, Hi: 2000}},
		Deny:  []RelayPort{{Lo: 1500, Hi: 1600}},
	}})
	if !ranged.PortAllowed(1000) || !ranged.PortAllowed(1500) || !ranged.PortAllowed(2000) || ranged.PortAllowed(999) || ranged.PortAllowed(2001) {
		t.Error(`allow "1000-2000" must admit exactly the range, sub-ranges included`)
	}
	allPorts := compile(t, &RelayPolicy{Ports: &RelayPorts{
		Allow: []RelayPort{{Lo: 1, Hi: 65535}},
	}})
	if !allPorts.PortAllowed(22) || !allPorts.PortAllowed(53) || !allPorts.PortAllowed(65535) {
		t.Error(`allow "1-65535" must open every port`)
	}

	// A wide allow entry is the experiment posture: /0 admits every
	// address class outright.
	wide := compile(t, &RelayPolicy{Addresses: &RelayAddresses{
		Allow: []string{"0.0.0.0/0", "::/0"},
	}})
	if wide.CheckAddress(doc) != nil || wide.CheckAddress(cgn) != nil || wide.CheckAddress(loopback) != nil {
		t.Error("a /0 allow entry must admit every address class")
	}
}

// TestRelayOverlapEntries pins the startup warning's overlap detection
// (the ACL's OverlapEntries twin): port ranges overlap by intersection,
// address prefixes by nesting either way, disjoint pairs stay silent.
func TestRelayOverlapEntries(t *testing.T) {
	if RelayOverlapEntries(nil) != nil {
		t.Error("nil policy: want no overlaps")
	}
	for _, tc := range []struct {
		name string
		p    *RelayPolicy
		want bool
	}{
		{"same port both lists", &RelayPolicy{Ports: &RelayPorts{
			Allow: []RelayPort{{Lo: 443, Hi: 443}}, Deny: []RelayPort{{Lo: 443, Hi: 443}},
		}}, true},
		{"allow range covers deny sub-range", &RelayPolicy{Ports: &RelayPorts{
			Allow: []RelayPort{{Lo: 1000, Hi: 2000}}, Deny: []RelayPort{{Lo: 1500, Hi: 1600}},
		}}, true},
		{"disjoint ports", &RelayPolicy{Ports: &RelayPorts{
			Allow: []RelayPort{{Lo: 443, Hi: 443}}, Deny: []RelayPort{{Lo: 53, Hi: 53}},
		}}, false},
		{"allow nested in deny", &RelayPolicy{Addresses: &RelayAddresses{
			Allow: []string{"10.1.2.3"}, Deny: []string{"10.0.0.0/8"},
		}}, true},
		{"allow covers deny", &RelayPolicy{Addresses: &RelayAddresses{
			Allow: []string{"192.168.0.0/24"}, Deny: []string{"0.0.0.0/0"},
		}}, true},
		{"disjoint prefixes", &RelayPolicy{Addresses: &RelayAddresses{
			Allow: []string{"192.168.0.0/24"}, Deny: []string{"10.0.0.0/8"},
		}}, false},
		{"invalid entries are not overlaps", &RelayPolicy{Addresses: &RelayAddresses{
			Allow: []string{"not-an-ip"}, Deny: []string{"10.0.0.0/8"},
		}}, false},
	} {
		got := RelayOverlapEntries(tc.p)
		if (len(got) > 0) != tc.want {
			t.Errorf("%s: overlaps = %v, want overlap=%v", tc.name, got, tc.want)
		}
	}
}

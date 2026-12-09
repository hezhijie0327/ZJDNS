package config

import (
	"net/netip"
	"testing"
)

// TestRelayPolicyCompile pins the shared compile step both relay roles
// consume: nil handling, the fail-closed 443 default, port and blacklist
// entry validation, and the CIDR mask.
func TestRelayPolicyCompile(t *testing.T) {
	if c, err := (*RelayPolicy)(nil).Compile(); c != nil || err != nil {
		t.Fatalf("nil policy: want (nil, nil), got (%v, %v)", c, err)
	}
	for _, ports := range [][]int{{0}, {65536}, {443, 0}} {
		if _, err := (&RelayPolicy{AllowPorts: ports}).Compile(); err == nil {
			t.Errorf("allow_ports %v: want a port-range error, got nil", ports)
		}
	}
	if _, err := (&RelayPolicy{BlacklistedIPs: []string{"not-an-ip"}}).Compile(); err == nil {
		t.Fatal("invalid blacklisted_ips entry: want error, got nil")
	}
}

// TestCompiledRelayPolicyGates pins the three gate methods at every
// relaxation level: the fail-closed default, the private-targets opt-in
// (loopback included), the allow_any_target experiment switch, and the
// blacklisted_ips deny list that wins over every relaxation.
func TestCompiledRelayPolicyGates(t *testing.T) {
	compile := func(t *testing.T, p *RelayPolicy) *CompiledRelayPolicy {
		t.Helper()
		c, err := p.Compile()
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		return c
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	lab := netip.MustParseAddr("10.1.2.3")
	doc := netip.MustParseAddr("192.0.2.1")

	def := compile(t, &RelayPolicy{})
	if def.CheckAddress(loopback) == nil || def.CheckAddress(lab) == nil || def.CheckAddress(doc) == nil {
		t.Error("default gate: loopback, RFC 1918 and §10.3 targets must be rejected")
	}
	if def.PortAllowed(443) != true || def.PortAllowed(8443) {
		t.Error("default ports: want 443 only (fail-closed)")
	}

	priv := compile(t, &RelayPolicy{AllowPrivateTargets: true})
	if priv.CheckAddress(loopback) != nil || priv.CheckAddress(lab) != nil {
		t.Error("allow_private_targets: loopback and RFC 1918 must be admitted")
	}
	if priv.CheckAddress(doc) == nil {
		t.Error("allow_private_targets: the §10.3 special-use table must still reject")
	}

	anyTarget := compile(t, &RelayPolicy{AllowAnyTarget: true})
	if anyTarget.CheckAddress(doc) != nil || !anyTarget.PortAllowed(22) {
		t.Error("allow_any_target: every address and port must qualify")
	}

	black := compile(t, &RelayPolicy{AllowAnyTarget: true, BlacklistedIPs: []string{"10.0.0.0/8", "192.0.2.1"}})
	if !black.IsBlacklisted(netip.MustParseAddr("10.9.9.9")) {
		t.Error(`"10.0.0.0/8": 10.9.9.9 must match the masked prefix`)
	}
	if !black.IsBlacklisted(lab) {
		t.Error("bare-IP prefix parse: exact host must match")
	}
	if black.IsBlacklisted(netip.MustParseAddr("11.0.0.1")) {
		t.Error("address outside every prefix must not be blacklisted")
	}
	if black.CheckAddress(lab) != nil || black.PortAllowed(22) != true {
		t.Error("blacklisted_ips must win over allow_any_target: deny the address, keep the port gate open")
	}
}

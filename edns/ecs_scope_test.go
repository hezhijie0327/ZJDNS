package edns

import (
	"net"
	"net/netip"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// useECSScope publishes a maximum cacheable prefix pair for one test and
// restores the previous one afterwards (NewHandler publishes too).
func useECSScope(t *testing.T, ecs config.ECSConfig) {
	t.Helper()
	v4, v6 := config.ECSScope()
	t.Cleanup(func() { config.SetECSScope(config.ECSConfig{IPv4Prefix: int(v4), IPv6Prefix: int(v6)}) })
	config.SetECSScope(ecs)
}

func addrOf(s string) net.IP { return netip.MustParseAddr(s).AsSlice() }

func queryMsg(t *testing.T) *dns.Msg {
	t.Helper()
	msg := new(dns.Msg)
	_ = dnsutil.SetQuestion(msg, "example.com.", dns.TypeA)
	return msg
}

// TestECSScope_ConfigurablePrefix pins the operator knob: with
// ipv4_prefix / ipv6_prefix configured, the bare-IP default, a public
// client's derived option and the outbound clamp all follow it — RFC 7871
// §7.1.1 clamps to the resolver's maximum cacheable prefix, not to a
// constant.
func TestECSScope_ConfigurablePrefix(t *testing.T) {
	useECSScope(t, config.ECSConfig{})

	h, err := NewHandler(config.ECSConfig{IPv4: "1.2.3.4", IPv6: "auto", IPv4Prefix: 32, IPv6Prefix: 64})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if v4, v6 := config.ECSScope(); v4 != 32 || v6 != 64 {
		t.Fatalf("scope after NewHandler = /%d, /%d — want /32, /64", v4, v6)
	}

	// The bare-IP default was parsed under the published scope.
	if stored := h.defaultECSIPv4.Load(); stored == nil || stored.SourcePrefix != 32 || string(stored.Address) != string(addrOf("1.2.3.4")) {
		t.Errorf("bare-IP default = %+v — want 1.2.3.4/32", stored)
	}
	// A public client's derived option: FAMILY follows the address, the
	// prefix is the family's configured maximum.
	if got := h.ECSForClient(addrOf("203.0.113.77")); got == nil || got.SourcePrefix != 32 || string(got.Address) != string(addrOf("203.0.113.77")) {
		t.Errorf("public IPv4 client derived %+v — want 203.0.113.77/32", got)
	}
	if got := h.ECSForClient(addrOf("2001:db8:1:2:3:4:5:6")); got == nil || got.Family != 2 || got.SourcePrefix != 64 || string(got.Address) != string(addrOf("2001:db8:1:2::")) {
		t.Errorf("public IPv6 client derived %+v — want 2001:db8:1:2::/64", got)
	}
	// The outbound clamp is the same pair: a /128 client option truncates
	// to /64, a /48 client option is never widened.
	client := &ECSOption{Family: 2, SourcePrefix: 128, Address: addrOf("2001:db8:1:2:3:4:5:6")}
	if out := OutboundECS(client); out == nil || out.SourcePrefix != 64 || string(out.Address) != string(addrOf("2001:db8:1:2::")) {
		t.Errorf("outbound /128 under a /64 scope = %+v — want 2001:db8:1:2::/64", out)
	}
	if out := OutboundECS(&ECSOption{Family: 2, SourcePrefix: 48, Address: addrOf("2001:db8::")}); out == nil || out.SourcePrefix != 48 {
		t.Errorf("outbound /48 under a /64 scope = %+v — want /48 (the shorter of the two)", out)
	}

	// A CIDR default keeps its own length, and the wire clamps it to the
	// configured maximum like any other option.
	h2, err := NewHandler(config.ECSConfig{IPv4: "1.2.3.0/24", IPv4Prefix: 20})
	if err != nil {
		t.Fatalf("NewHandler(cidr default): %v", err)
	}
	stored := h2.defaultECSIPv4.Load()
	if stored == nil || stored.SourcePrefix != 24 {
		t.Fatalf("CIDR default = %+v — want its own /24", stored)
	}
	if out := OutboundECS(stored); out == nil || out.SourcePrefix != 20 || string(out.Address) != string(addrOf("1.2.0.0")) {
		t.Errorf("outbound /24 default under a /20 scope = %+v — want 1.2.0.0/20", out)
	}
}

// TestECSScope_Defaults pins the untouched default: /24 and /56 everywhere.
func TestECSScope_Defaults(t *testing.T) {
	useECSScope(t, config.ECSConfig{})
	h, err := NewHandler(config.ECSConfig{IPv4: "auto", IPv6: "auto"})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if got := h.ECSForClient(addrOf("203.0.113.77")); got == nil || got.SourcePrefix != DefaultECSv4Len || string(got.Address) != string(addrOf("203.0.113.0")) {
		t.Errorf("default-scope IPv4 client derived %+v — want 203.0.113.0/24", got)
	}
}

// TestOutboundECS_ZeroPrefix pins RFC 7871 §7.1.2: a /0 option asks to hide
// the client's address — the resolver MUST NOT add it, so no ECS goes out
// — while the client-facing echo still carries the option (§7.2.1: the
// response's FAMILY and SOURCE PREFIX-LENGTH match the query).
func TestOutboundECS_ZeroPrefix(t *testing.T) {
	zero := &ECSOption{Family: 1, SourcePrefix: 0, Address: addrOf("203.0.113.77")}
	if got := OutboundECS(zero); got != nil {
		t.Errorf("OutboundECS(/0) = %+v, want nil (RFC 7871 §7.1.2)", got)
	}
	h := &Handler{}
	out := queryMsg(t)
	h.ApplyToMessage(out, MessageOptions{ECS: zero, IsRequest: true})
	if sub := ecsOf(out); sub != nil {
		t.Errorf("a /0 client option produced an upstream ECS option %+v", sub)
	}
	echo := queryMsg(t)
	h.ApplyToMessage(echo, MessageOptions{ECS: zero})
	if sub := ecsOf(echo); sub == nil || sub.Netmask != 0 || sub.Family != 1 {
		t.Errorf("client echo of a /0 option = %+v — want family 1, source prefix 0", sub)
	}
	if !VerifyECSResponse(OutboundECS(zero), &ECSOption{Family: 1, SourcePrefix: 24, Address: addrOf("203.0.113.0")}) {
		t.Error("a /0 query leaves nothing to verify — an upstream echo must not fail it")
	}
}

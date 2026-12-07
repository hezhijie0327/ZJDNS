package edns

import (
	"net"
	"net/netip"
	"testing"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestECSForClient(t *testing.T) {
	newH := func(t *testing.T, ipv4, ipv6 string) *Handler {
		t.Helper()
		h, err := NewHandler(config.ECSConfig{IPv4: ipv4, IPv6: ipv6})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		return h
	}
	// RFC 7871 §7.1.1: FAMILY follows the client address, never the query
	// type — the qtype parameter is gone, so every case below is
	// qtype-independent by construction.
	check := func(t *testing.T, h *Handler, ip, wantAddr string, wantFamily uint16, wantPrefixInt int) {
		t.Helper()
		ecs := h.ECSForClient(net.ParseIP(ip))
		if ecs == nil {
			t.Fatalf("ECSForClient(%s) = nil, want %s/%d", ip, wantAddr, wantPrefixInt)
		}
		if got := ecs.Address.String(); got != wantAddr {
			t.Errorf("ECSForClient(%s) address = %s, want %s", ip, got, wantAddr)
		}
		if ecs.Family != wantFamily {
			t.Errorf("ECSForClient(%s) family = %d, want %d", ip, ecs.Family, wantFamily)
		}
		if got := int(ecs.SourcePrefix); got != wantPrefixInt {
			t.Errorf("ECSForClient(%s) prefix = %d, want %d", ip, got, wantPrefixInt)
		}
	}

	t.Run("public clients derive their own subnet", func(t *testing.T) {
		// The configured egress 1.2.3.0/24 must NOT leak in.
		h := newH(t, "1.2.3.0/24", "2001:db8::/32")
		check(t, h, "93.184.216.34", "93.184.216.0", dnsutil.IPv4Family, 24)
		check(t, h, "2606:4700:4700::1111", "2606:4700:4700::", dnsutil.IPv6Family, 56)
	})
	t.Run("private clients keep their family, egress address", func(t *testing.T) {
		h := newH(t, "1.2.3.0/24", "2001:db8::/32")
		check(t, h, "192.168.1.5", "1.2.3.0", dnsutil.IPv4Family, 24)
		check(t, h, "169.254.1.1", "1.2.3.0", dnsutil.IPv4Family, 24)
		// ::1 and ULA are IPv6 — the IPv6 egress, not the v4 one.
		check(t, h, "::1", "2001:db8::", dnsutil.IPv6Family, 32)
		check(t, h, "fd00::5", "2001:db8::", dnsutil.IPv6Family, 32)
	})
	t.Run("nil client falls back to the IPv4 slot", func(t *testing.T) {
		check(t, newH(t, "1.2.3.0/24", "2001:db8::/32"), "", "1.2.3.0", dnsutil.IPv4Family, 24)
	})
	t.Run("unset family slot falls back to the other", func(t *testing.T) {
		// v6 client served by the IPv4 egress, and the reverse.
		check(t, newH(t, "1.2.3.0/24", ""), "::1", "1.2.3.0", dnsutil.IPv4Family, 24)
		check(t, newH(t, "", "2001:db8::/32"), "192.168.1.5", "2001:db8::", dnsutil.IPv6Family, 32)
	})
	t.Run("empty config stays off even for public clients", func(t *testing.T) {
		if ecs := newH(t, "", "").ECSForClient(net.ParseIP("93.184.216.34")); ecs != nil {
			t.Fatalf("ECSForClient with empty config = %+v, want nil", ecs)
		}
	})
}

func TestECSConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.ECSConfig
		wantErr bool
	}{
		{"empty config", config.ECSConfig{}, true},
		{"IPv4 only valid", config.ECSConfig{IPv4: "1.2.3.0/24"}, false},
		{"IPv6 only valid", config.ECSConfig{IPv6: "2001:db8::/32"}, false},
		{"both valid", config.ECSConfig{IPv4: "1.2.3.0/24", IPv6: "2001:db8::/32"}, false},
		{"invalid value", config.ECSConfig{IPv4: "not-an-ip"}, true},
		{"auto value valid", config.ECSConfig{IPv4: "auto", IPv6: "auto"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestECSConfig_IsEmpty(t *testing.T) {
	empty := config.ECSConfig{}
	if !empty.IsEmpty() {
		t.Error("empty config should be empty")
	}
	v4 := config.ECSConfig{IPv4: "1.2.3.0/24"}
	if v4.IsEmpty() {
		t.Error("config with IPv4 should not be empty")
	}
}

func TestECSConfig_HasAuto(t *testing.T) {
	static := config.ECSConfig{IPv4: "1.2.3.0/24"}
	if static.HasAuto() {
		t.Error("static config should not have auto")
	}
	auto := config.ECSConfig{IPv4: "auto"}
	if !auto.HasAuto() {
		t.Error("auto config should have auto")
	}
}

func TestECSOption(t *testing.T) {
	opt := &ECSOption{
		Family:       1,
		SourcePrefix: 24,
		ScopePrefix:  0,
		Address:      net.ParseIP("1.2.3.0"),
	}
	if opt.Family != 1 {
		t.Errorf("Family = %d, want 1", opt.Family)
	}
	if opt.SourcePrefix != 24 {
		t.Errorf("SourcePrefix = %d, want 24", opt.SourcePrefix)
	}
}

// TestParseFromDNS_ClientSubnetRoundTrip verifies that an ECS subnet sent by
// a client is correctly parsed from the incoming DNS message and re-applied
// to the response via ApplyToMessage.  This ensures the client's own subnet
// is echoed back rather than replaced by the server's default ECS.
func TestParseFromDNS_ClientSubnetRoundTrip(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	tests := []struct {
		name    string
		family  uint16
		netmask uint8
		address string
	}{
		{"IPv4 /32", 1, 32, "101.132.169.0"},
		{"IPv4 /24", 1, 24, "10.0.0.0"},
		{"IPv4 /0", 1, 0, "0.0.0.0"},
		{"IPv6 /64", 2, 64, "2001:db8::"},
		{"IPv6 /128", 2, 128, "2001:db8::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build an incoming request message carrying the client's ECS.
			req := new(dns.Msg)
			dnsutil.SetQuestion(req, "example.com.", dns.TypeA)
			req.Pseudo = append(req.Pseudo, &dns.SUBNET{
				Family:  tt.family,
				Netmask: tt.netmask,
				Scope:   0,
				Address: netip.MustParseAddr(tt.address),
			})

			// Parse the ECS from the incoming request.
			parsed := h.ParseFromDNS(req)
			if parsed == nil {
				t.Fatal("ParseFromDNS returned nil for client ECS")
			}
			if parsed.Family != tt.family {
				t.Errorf("Family = %d, want %d", parsed.Family, tt.family)
			}
			if parsed.SourcePrefix != tt.netmask {
				t.Errorf("SourcePrefix = %d, want %d", parsed.SourcePrefix, tt.netmask)
			}
			if !parsed.Address.Equal(net.ParseIP(tt.address)) {
				t.Errorf("Address = %s, want %s", parsed.Address, tt.address)
			}

			// Apply the parsed ECS to a response message.
			resp := new(dns.Msg)
			zdnsutil.SetReply(resp, req)
			h.ApplyToMessage(resp, MessageOptions{ECS: parsed, ClientWantsPadding: true})

			// Verify the response contains the client's SUBNET.
			var found bool
			for _, rr := range resp.Pseudo {
				subnet, ok := rr.(*dns.SUBNET)
				if !ok {
					continue
				}
				found = true
				if subnet.Family != tt.family {
					t.Errorf("response Family = %d, want %d", subnet.Family, tt.family)
				}
				if subnet.Netmask != tt.netmask {
					t.Errorf("response Netmask = %d, want %d", subnet.Netmask, tt.netmask)
				}
				if subnet.Scope != DefaultECSScope {
					t.Errorf("response Scope = %d, want %d", subnet.Scope, DefaultECSScope)
				}
				wantAddr := netip.MustParseAddr(tt.address)
				if subnet.Address != wantAddr {
					t.Errorf("response Address = %s, want %s", subnet.Address, wantAddr)
				}
			}
			if !found {
				t.Error("response missing SUBNET pseudo record")
			}
		})
	}
}

// TestParseFromDNS_NoECS ensures a request without an ECS option returns nil.
func TestParseFromDNS_NoECS(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "example.com.", dns.TypeA)
	// No Pseudo record — no ECS.

	parsed := h.ParseFromDNS(req)
	if parsed != nil {
		t.Errorf("expected nil for request without ECS, got %+v", parsed)
	}
}

// TestParseFromDNS_OnlyCookie ensures ParseFromDNS returns nil when the
// request has a COOKIE but no SUBNET (it must not return the cookie as ECS).
func TestParseFromDNS_OnlyCookie(t *testing.T) {
	h, err := NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	req := new(dns.Msg)
	dnsutil.SetQuestion(req, "example.com.", dns.TypeA)
	req.Pseudo = append(req.Pseudo, &dns.COOKIE{Cookie: "0102030405060708090a0b0c0d0e0f10"})

	parsed := h.ParseFromDNS(req)
	if parsed != nil {
		t.Errorf("expected nil when only cookie is present, got %+v", parsed)
	}
}

func TestVerifyECSResponse(t *testing.T) {
	ip4 := net.ParseIP("1.2.3.0").To4()
	ip6 := net.ParseIP("2001:db8::")

	// Matching
	q := &ECSOption{Family: 1, SourcePrefix: 24, Address: ip4}
	r := &ECSOption{Family: 1, SourcePrefix: 24, Address: ip4}
	if !VerifyECSResponse(q, r) {
		t.Error("matching ECS should verify")
	}
	// Family mismatch
	r2 := &ECSOption{Family: 2, SourcePrefix: 24}
	if VerifyECSResponse(q, r2) {
		t.Error("family mismatch should fail")
	}
	// Prefix mismatch
	r3 := &ECSOption{Family: 1, SourcePrefix: 16, Address: ip4}
	if VerifyECSResponse(q, r3) {
		t.Error("prefix mismatch should fail")
	}
	// /0 — no address bits to compare
	q0 := &ECSOption{Family: 1, SourcePrefix: 0, Address: nil}
	r0 := &ECSOption{Family: 1, SourcePrefix: 0, Address: net.ParseIP("9.9.9.9")}
	if !VerifyECSResponse(q0, r0) {
		t.Error("/0 should always verify")
	}
	// IPv6 matching
	q6 := &ECSOption{Family: 2, SourcePrefix: 56, Address: ip6}
	r6 := &ECSOption{Family: 2, SourcePrefix: 56, Address: ip6}
	if !VerifyECSResponse(q6, r6) {
		t.Error("IPv6 matching should verify")
	}
	// Nil handling
	if !VerifyECSResponse(nil, r) {
		t.Error("nil query should verify")
	}
	if !VerifyECSResponse(q, nil) {
		t.Error("nil response should verify")
	}
}

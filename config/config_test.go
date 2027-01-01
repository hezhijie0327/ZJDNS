package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	zstamp "zjdns/internal/stamp"

	"codeberg.org/miekg/dns"
)

func TestLoadConfig_DefaultPortsApplied(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	content := `{"server": {"listeners": [{"proto": "udp", "port": "53"}, {"proto": "tls", "port": "853"}], "certificate": {"domain": "test.example.com", "tls": {"self_signed": true}}}, "upstreams": [{"address": "8.8.8.8:53", "proto": "udp"}]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	tls := cfg.Listener("tls")
	if tls == nil || tls.Port != "853" {
		t.Errorf("TLS listener = %v, want port 853", tls)
	}
}

func TestLoadConfig_FileNotFound(t *testing.T) {
	_, err := LoadConfig("/nonexistent/config.json")
	if err == nil {
		t.Error("expected error for nonexistent config file")
	}
}

func TestLoadConfig_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestLoadConfig_MissingServer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	// Empty config should load successfully with no listeners enabled.
	if slices.ContainsFunc(cfg.Server.Listeners, func(l ListenerConfig) bool { return l.Proto == ProtoUDP }) {
		t.Error("expected empty protocol config")
	}
}

func TestUpstreamServer_IsRecursive(t *testing.T) {
	s := &UpstreamServer{Protocol: ProtoRecursive}
	if !s.IsRecursive() {
		t.Error("protocol=recursive should report as recursive")
	}

	s2 := &UpstreamServer{Address: "8.8.8.8:53"}
	if s2.IsRecursive() {
		t.Error("normal upstream should not report as recursive")
	}
}

func TestCacheSettings_MaxEntriesDefaults(t *testing.T) {
	// Limit 0 should be handled by the cache package (defaults to the config default).
	s := ServerSettings{Features: FeatureFlags{Cache: CacheSettings{Entries: CacheStoreSettings{Limit: LimitSettings{}}}}}
	if s.Features.Cache.Entries.Limit.Mem != 0 || s.Features.Cache.Entries.Limit.Disk != 0 {
		t.Error("Limit=0 should be allowed (cache will default)")
	}
}

func TestECSOption_Normalize(t *testing.T) {
	tests := []struct {
		name   string
		opt    *ECSOption
		wantIP string
	}{
		{
			name:   "nil option",
			opt:    nil,
			wantIP: "",
		},
		{
			name:   "nil address",
			opt:    &ECSOption{Family: 1, SourcePrefix: 24, Address: nil},
			wantIP: "",
		},
		{
			name:   "zero prefix",
			opt:    &ECSOption{Family: 1, SourcePrefix: 0, Address: net.ParseIP("1.2.3.4")},
			wantIP: "1.2.3.4",
		},
		{
			name:   "IPv4 /24 masks to network",
			opt:    &ECSOption{Family: 1, SourcePrefix: 24, Address: net.ParseIP("101.132.169.46")},
			wantIP: "101.132.169.0",
		},
		{
			name:   "IPv4 /24 already network",
			opt:    &ECSOption{Family: 1, SourcePrefix: 24, Address: net.ParseIP("101.132.169.0")},
			wantIP: "101.132.169.0",
		},
		{
			name:   "IPv6 /64 masks to network",
			opt:    &ECSOption{Family: 2, SourcePrefix: 64, Address: net.ParseIP("2408:4002:100b:6900:d57c:9d51:9858:25a4")},
			wantIP: "2408:4002:100b:6900::",
		},
		{
			name:   "IPv4 /32 keeps host",
			opt:    &ECSOption{Family: 1, SourcePrefix: 32, Address: net.ParseIP("192.168.1.100")},
			wantIP: "192.168.1.100",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opt.Normalize()
			if tt.opt == nil {
				if tt.wantIP != "" {
					t.Error("expected non-nil option")
				}
				return
			}
			if tt.wantIP == "" {
				if tt.opt.Address != nil {
					t.Errorf("Address = %v, want nil", tt.opt.Address)
				}
				return
			}
			if tt.opt.Address.String() != tt.wantIP {
				t.Errorf("Address = %v, want %v", tt.opt.Address, tt.wantIP)
			}
		})
	}
}

func TestUpstreamServer_DefenseFlagsParsed(t *testing.T) {
	tests := []struct {
		name      string
		json      string
		wantNames []string
	}{
		{"all on", `[{"proto":"recursive","defense":["poisonguard","spoofguard","splitguard","hopguard"]}]`, []string{"poisonguard", "spoofguard", "splitguard", "hopguard"}},
		{"all off", `[{"address":"8.8.8.8:53","proto":"udp"}]`, nil},
		{"only poisonguard", `[{"proto":"recursive","defense":["poisonguard"]}]`, []string{"poisonguard"}},
		{"ordered", `[{"address":"8.8.8.8:53","defense":["spoofguard","hopguard","capsguard"]}]`, []string{"spoofguard", "hopguard", "capsguard"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			path := filepath.Join(tmpDir, "config.json")
			cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}]},"upstreams":` + tt.json + `}`
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := LoadConfig(path)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if len(c.Upstream) != 1 {
				t.Fatalf("expected 1 upstream, got %d", len(c.Upstream))
			}
			got := c.Upstream[0].Defense
			if !slices.Equal(got, tt.wantNames) {
				t.Errorf("Defense = %v, want %v", got, tt.wantNames)
			}
		})
	}
}

func TestValidateUpstreamServers_InvalidDefense(t *testing.T) {
	cases := []struct {
		name string
		json string
	}{
		{"unknown defense name", `[{"proto":"recursive","defense":["poisonguard","typo_guard"]}]`},
		{"duplicate defense name", `[{"proto":"recursive","defense":["spoofguard","spoofguard"]}]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			path := filepath.Join(tmpDir, "config.json")
			cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}]},"upstreams":` + tc.json + `}`
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Errorf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestValidateUpstreamServers_InvalidProtocol(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},"upstreams":[{"address":"8.8.8.8:53","proto":"invalid_proto"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid protocol")
	}
}

func TestValidateUpstreamServers_EmptyAddress(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},"upstreams":[{"proto":"udp"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for empty upstream address")
	}
}

func TestValidateUpstreamServers_AllFallbackRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},"upstreams":[{"address":"8.8.8.8:53","fallback":true}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for an all-fallback upstream list")
	}
}

func TestLoadConfig_InvalidTrustedProxies(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"},"trusted_proxies":["10.0.0.0/8","not-a-cidr"]}}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid trusted_proxies entry")
	}
}

func TestLoadConfig_InvalidACL(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"},"acl":{"allow":["10.0.0.0/8"],"deny":["10.0.0.0/244"]}}}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid acl entry")
	}
}

func TestACLSettings_Parsed(t *testing.T) {
	a := ACLSettings{Allow: []string{"10.0.0.0/8", "192.0.2.1", "Alice"}, Deny: []string{"198.51.100.0/24", "badclient"}}
	allow, deny, err := a.Parsed()
	if err != nil {
		t.Fatalf("Parsed() error = %v", err)
	}
	if len(allow.Nets) != 2 || len(allow.Names) != 1 || allow.Names[0] != "alice" {
		t.Errorf("allow = %d nets / %v names, want 2 nets / [alice]", len(allow.Nets), allow.Names)
	}
	if len(deny.Nets) != 1 || len(deny.Names) != 1 {
		t.Errorf("deny = %d nets / %d names, want 1/1", len(deny.Nets), len(deny.Names))
	}
	if a.IsEmpty() {
		t.Error("IsEmpty() = true for configured ACL")
	}
	var zero ACLSettings
	if zero.IsEmpty() == false {
		t.Error("IsEmpty() = false for zero ACL")
	}
}

func TestValidateUpstreamServers_FallbackWithPrimaryAccepted(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},"upstreams":[{"address":"8.8.8.8:53"},{"address":"1.1.1.1:53","fallback":true}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("fallback with a primary rejected: %v", err)
	}
	if !c.Upstream[1].Fallback {
		t.Error("fallback flag not parsed")
	}
}

func TestDDRRecords_AllProtocolsEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// Enable every encrypted protocol; HTTPS + HTTP3 + HTTPoverTLCP + DNSCrypt
	// share port 443, TLS + QUIC + TLCP + DTLCP share port 853.
	cfg := `{
		"server": {
			"listeners": [
				{"proto": "tls", "port": "853"},
				{"proto": "quic", "port": "853"},
				{"proto": "https", "port": "443"},
				{"proto": "http3", "port": "443"},
				{"proto": "dtls", "port": "853"},
				{"proto": "tlcp", "port": "853"},
				{"proto": "http-tlcp", "port": "443"},
				{"proto": "dtlcp", "port": "853"}
			],
			"certificate": {"domain": "dns.example.com", "tls": {"self_signed": true}, "tlcp": {"self_signed": true}},
			"features": {"ddr": {"ipv4": "127.0.0.1", "ipv6": "::1"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	// Find the _dns.resolver.arpa zone rule.
	var svcbRecords []ZoneRecord
	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			svcbRecords = zr.Answer
			break
		}
	}
	if len(svcbRecords) == 0 {
		t.Fatal("no SVCB records for _dns.resolver.arpa")
	}

	// Expected: 2 records aggregated by port (all protocols share 443/853).
	// Port 443: HTTPS(h2) + HTTP3(h3) + HTTPTLCP(h2) + DNSCrypt → alpn=h2,h3 + dohpath
	// Port 853: TLS(dot) + QUIC(doq) + TLCP(dot) + DTLS(dot) + DTLCP(dot) → alpn=doq,dot
	want := []string{
		`1 dns.example.com alpn=h2,h3 port=443 dohpath="/dns-query{?dns}" ipv4hint=127.0.0.1 ipv6hint=::1`,
		`2 dns.example.com alpn=doq,dot port=853 ipv4hint=127.0.0.1 ipv6hint=::1`,
	}
	if len(svcbRecords) != len(want) {
		t.Fatalf("got %d SVCB records, want %d:\n%v", len(svcbRecords), len(want), svcbRecords)
	}
	for i, w := range want {
		if svcbRecords[i].Type != dns.TypeSVCB {
			t.Errorf("record %d: Type = %d, want SVCB(%d)", i, svcbRecords[i].Type, dns.TypeSVCB)
		}
		if svcbRecords[i].Content != w {
			t.Errorf("record %d:\n  got  %s\n  want %s", i, svcbRecords[i].Content, w)
		}
	}

	// Verify the domain zone rule also exists.
	foundDomain := false
	for _, zr := range c.Zone {
		if zr.Name == "dns.example.com" {
			foundDomain = true
			break
		}
	}
	if !foundDomain {
		t.Error("missing A/AAAA zone rule for dns.example.com")
	}
}

func TestDDRRecords_HTTPSOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := `{
		"server": {
			"listeners": [
				{"proto": "https", "port": "443"}
			],
			"certificate": {"domain": "dns.example.com", "tls": {"self_signed": true}},
			"features": {"ddr": {"ipv4": "1.2.3.4"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	var svcbRecords []ZoneRecord
	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			svcbRecords = zr.Answer
			break
		}
	}
	if len(svcbRecords) != 1 {
		t.Fatalf("got %d SVCB records, want 1", len(svcbRecords))
	}
	want := `1 dns.example.com alpn=h2 port=443 dohpath="/dns-query{?dns}" ipv4hint=1.2.3.4`
	if svcbRecords[0].Content != want {
		t.Errorf("got  %s\nwant %s", svcbRecords[0].Content, want)
	}
}

func TestDDRRecords_DifferentPorts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// TLS on 853, QUIC on 784 (different); DTLS on 8853 produces no record —
	// a UDP-only endpoint has no RFC 9461 §4.1 ALPN to advertise ("dot" is
	// DoT over TCP), so advertising it would attract unconnectable clients.
	cfg := `{
		"server": {
			"listeners": [
				{"proto": "tls", "port": "853"},
				{"proto": "quic", "port": "784"},
				{"proto": "dtls", "port": "8853"}
			],
			"certificate": {"domain": "dns.example.com", "tls": {"self_signed": true}},
			"features": {"ddr": {"ipv4": "10.0.0.1"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	var svcbRecords []ZoneRecord
	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			svcbRecords = zr.Answer
			break
		}
	}
	if len(svcbRecords) != 2 {
		t.Fatalf("got %d SVCB records, want 2 (the DTLS-only port advertises nothing)", len(svcbRecords))
	}
	// Sorted: stream group by port → 784 < 853 < 8853
	// Port 784: QUIC(doq) only
	want0 := `1 dns.example.com alpn=doq port=784 ipv4hint=10.0.0.1`
	if svcbRecords[0].Content != want0 {
		t.Errorf("record 0:\n  got  %s\n  want %s", svcbRecords[0].Content, want0)
	}
	// Port 853: TLS(dot) only
	want1 := `2 dns.example.com alpn=dot port=853 ipv4hint=10.0.0.1`
	if svcbRecords[1].Content != want1 {
		t.Errorf("record 1:\n  got  %s\n  want %s", svcbRecords[1].Content, want1)
	}
}

func TestDDRRecords_TLSAndDTLS_SamePort(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// TLS (TCP) and DTLS (UDP) on the same port — same ALPN (dot),
	// different transports, no port conflict.  Should merge into one record.
	cfg := `{
		"server": {
			"listeners": [
				{"proto": "tls", "port": "853"},
				{"proto": "dtls", "port": "853"}
			],
			"certificate": {"domain": "dns.example.com", "tls": {"self_signed": true}},
			"features": {"ddr": {"ipv4": "10.0.0.1"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	var svcbRecords []ZoneRecord
	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			svcbRecords = zr.Answer
			break
		}
	}
	if len(svcbRecords) != 1 {
		t.Fatalf("got %d SVCB records, want 1 (merged)", len(svcbRecords))
	}
	want := `1 dns.example.com alpn=dot port=853 ipv4hint=10.0.0.1`
	if svcbRecords[0].Content != want {
		t.Errorf("got  %s\nwant %s", svcbRecords[0].Content, want)
	}
}

func TestDDRRecords_NoSecureProtocols(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// DDR configured but no secure protocols enabled → should be skipped.
	cfg := `{
		"server": {
			"listeners": [{"proto": "udp", "port": "53535"}],
			"certificate": {"domain": "dns.example.com"},
			"features": {"ddr": {"ipv4": "127.0.0.1"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			t.Error("DDR should be disabled when no secure protocols are enabled")
		}
	}
}

func TestDDRRecords_Disabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// DDR enabled but no certificate domain → should be skipped.
	cfg := `{
		"server": {
			"features": {"ddr": {"ipv4": "127.0.0.1"}}
		}
	}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	for _, zr := range c.Zone {
		if zr.Name == "_dns.resolver.arpa" {
			t.Error("DDR should be disabled when certificate.domain is missing")
		}
	}
}

func TestValidateConfig_MissingCertDomain(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"tls","port":"853"}]},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for TLS without cert domain")
	}
}

// ── R3-H2: DoH sdns:// stamp → config protocol ────────────────────────────────
// A DoH stamp must resolve to protocol "https" (the only DoH dispatch in the
// upstream client).  Previously it mapped to "doh", which bypassed validation
// (validateConfig runs before stamp normalization) and made every query fail
// with "unsupported protocol: doh".

func TestResolveStamp_DoH_ProtocolHTTPS(t *testing.T) {
	stamp := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDOH,
		Address:      "9.9.9.9:443",
		ProviderName: "dns.quad9.net:443",
		Path:         "/dns-query",
	}
	server := &UpstreamServer{Address: stamp.String()}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoHTTPS {
		t.Errorf("DoH stamp protocol = %q, want %q", server.Protocol, ProtoHTTPS)
	}
	if server.Address != "https://dns.quad9.net:443/dns-query" {
		t.Errorf("DoH stamp address = %q, want the built https:// URL", server.Address)
	}
}

func TestProtocolMatchesStamp_DoH(t *testing.T) {
	if !protocolMatchesStamp(ProtoHTTPS, zstamp.ProtoDOH) {
		t.Error("protocolMatchesStamp(https, ProtoDOH) should match")
	}
	if protocolMatchesStamp(ProtoHTTP, zstamp.ProtoDOH) {
		t.Error("protocolMatchesStamp(http, ProtoDOH) must not match — 'http' has no upstream dispatch")
	}
	if protocolMatchesStamp(ProtoUDP, zstamp.ProtoDOH) {
		t.Error("protocolMatchesStamp(udp, ProtoDOH) must not match")
	}
}

// ── R3-H2 family: DoT/DoQ stamps must map to the config protocol vocabulary ──
// The upstream client dispatches DoT under "tls" and DoQ under "quic" — the
// stamp names "dot"/"doq" produced a silently broken upstream ("unsupported
// protocol") exactly like the fixed "doh" case.

func TestResolveStamp_DoT_ProtocolTLS(t *testing.T) {
	stamp := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDOT,
		Address:      "9.9.9.9:853",
		ProviderName: "dns.quad9.net",
	}
	server := &UpstreamServer{Address: stamp.String()}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoTLS {
		t.Errorf("DoT stamp protocol = %q, want %q", server.Protocol, ProtoTLS)
	}
}

func TestResolveStamp_DoQ_ProtocolQUIC(t *testing.T) {
	stamp := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDOQ,
		Address:      "9.9.9.9:853",
		ProviderName: "dns.quad9.net",
	}
	server := &UpstreamServer{Address: stamp.String()}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoQUIC {
		t.Errorf("DoQ stamp protocol = %q, want %q", server.Protocol, ProtoQUIC)
	}
}

// TestResolveStamp_CertHashesCarried pins draft-denis-dns-stamps §6.2.1: a
// stamp's certificate pins must reach the upstream — dropped, a pinned DoT/
// DoQ/DoH upstream silently degrades to plain WebPKI validation.
func TestResolveStamp_CertHashesCarried(t *testing.T) {
	hashes := [][]byte{bytes.Repeat([]byte{0xAA}, 32), bytes.Repeat([]byte{0xBB}, 32)}
	for _, tc := range []struct {
		proto   zstamp.ProtoType
		wantLen int
	}{
		{zstamp.ProtoDOT, 2}, {zstamp.ProtoDOQ, 2}, {zstamp.ProtoDOH, 2}, {zstamp.ProtoDOH, 0},
	} {
		stamp := &zstamp.DNSStamp{
			Proto:        tc.proto,
			Address:      "9.9.9.9:853",
			ProviderName: "dns.quad9.net",
			Hashes:       hashes[:tc.wantLen],
		}
		server := &UpstreamServer{Address: stamp.String()}
		if err := resolveStamp(server, 0, "upstreams"); err != nil {
			t.Fatalf("resolveStamp(%v): %v", tc.proto, err)
		}
		if !slices.EqualFunc(server.CertHashes, hashes[:tc.wantLen], bytes.Equal) {
			t.Errorf("%v: CertHashes = %x, want the stamp's %d hashes", tc.proto, server.CertHashes, tc.wantLen)
		}
	}
}

func TestOverlapEntries(t *testing.T) {
	allow := ACLSettings{Allow: []string{"alice", "10.0.0.0/8", "203.0.113.7"}}
	deny := ACLSettings{Deny: []string{"alice", "badclient", "10.1.0.0/16", "10.0.0.0/8", "198.51.100.0/24"}}
	allowList, _, err := allow.Parsed()
	if err != nil {
		t.Fatal(err)
	}
	_, denyParsed, err := deny.Parsed()
	if err != nil {
		t.Fatal(err)
	}
	overlaps := OverlapEntries(allowList, denyParsed)
	// Expect: "alice" + both nested CIDR pairs (10.0.0.0/8 ⊃ 10.1.0.0/16, 10.0.0.0/8 == 10.0.0.0/8).
	if len(overlaps) != 3 {
		t.Errorf("got %d overlaps (%v), want 3", len(overlaps), overlaps)
	}
}

// TestValidateConfig_NonCanonicalPortSpellingRejected pins port
// canonicalization: "0443" parses to the same socket as "443"
// (strconv.Atoi accepts the leading zero), so the Incompatible QUIC/HTTP3
// pair must be caught through the non-canonical spelling too — the
// conflict gate and the port-topology group key compare strings, and two
// spellings of one port would form two groups on one real socket.
func TestValidateConfig_NonCanonicalPortSpellingRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"quic","port":"443"},{"proto":"http3","port":"0443"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "cannot share") {
		t.Errorf("expected same-port QUIC/HTTP3 rejection through the non-canonical spelling, got: %v", err)
	}
}

// TestValidateConfig_PortCanonicalized pins the write-back: a listener
// port that loads through a non-canonical spelling ("0443") must come out
// of LoadConfig canonical ("443") — every downstream consumer (topology
// group key, bind address, DDR records) keys on the string form.
func TestValidateConfig_PortCanonicalized(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"05353"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := loaded.Server.Listeners[0].Port; got != "5353" {
		t.Fatalf("listener port = %q, want canonical %q", got, "5353")
	}
}

// TestValidateConfig_UpstreamProtoNormalized pins the proto case handling:
// a case-variant upstream proto ("UDP") passed validation but keyed every
// runtime consumer (transport line dispatch, IsSecureProtocol, the
// fingerprint table) on the raw string — validation normalizes to the
// canonical lowercase vocabulary.
func TestValidateConfig_UpstreamProtoNormalized(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53","proto":"UDP"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := loaded.Upstream[0].Protocol; got != "udp" {
		t.Fatalf("upstream proto = %q, want normalized %q — the raw string would miss every exact-match consumer", got, "udp")
	}
}

// TestValidateConfig_QUICAndHTTP3SamePortRejected pins the byte-level
// demux boundary: DoQ and DoH3 are both QUIC and indistinguishable from
// the first datagram, so sharing one UDP port must fail validation instead
// of letting two listeners race for the same socket.
func TestValidateConfig_QUICAndHTTP3SamePortRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"quic","port":"443"},{"proto":"http3","port":"443"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "cannot share") {
		t.Errorf("expected same-port QUIC/HTTP3 rejection, got: %v", err)
	}
}

// TestValidateConfig_QUICHTTP3DNSCryptAnchorRejected pins Incompatible as
// absolute: DoQ and DoH3 stay mutually exclusive even when DNSCrypt sits on
// the same UDP port — the anchor rule (a third listener both sides share)
// must not bridge a byte-level impossibility (identical QUIC long headers).
func TestValidateConfig_QUICHTTP3DNSCryptAnchorRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"quic","port":"443"},{"proto":"http3","port":"443"},{"proto":"dnscrypt","port":"443"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "cannot share") {
		t.Errorf("expected anchor-bridged QUIC/HTTP3 rejection, got: %v", err)
	}
}

// TestValidateConfig_AnonymizedRiderModeRejected pins the anonymized
// rider's mode vocabulary: relay and dual are the mount modes; "target"
// is the riderless dnscrypt listener itself and must not reach the rider.
func TestValidateConfig_AnonymizedRiderModeRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"dnscrypt","port":"15443","riders":[{"name":"anonymized","mode":"target","relay":{"ports":{"allow":[443]}}}]}],"certificate":{"domain":"test.example.com","dnscrypt":{"public_key":"1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53","private_key":"BC1F1237E602BAF1F302329495008EC8A662AC33444A191E3CC4A8B44583D3BE1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53"}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), `mode must be "relay" or "dual"`) {
		t.Errorf("expected anonymized mode=target rejection, got: %v", err)
	}
}

// TestValidateConfig_AnonymizedRiderRelayPolicy: the anonymized rider's
// relay{} block goes through the same relay-policy validation as every other
// relay block — a malformed entry fails at load, not at listener assembly.
func TestValidateConfig_AnonymizedRiderRelayPolicy(t *testing.T) {
	const body = `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"dnscrypt","port":"15443","riders":[{"name":"anonymized","mode":"relay","relay":{"addresses":{"allow":%s}}}]}],"certificate":{"domain":"test.example.com","dnscrypt":{"public_key":"1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53","private_key":"BC1F1237E602BAF1F302329495008EC8A662AC33444A191E3CC4A8B44583D3BE1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53"}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	for _, tc := range []struct{ name, entries, wantErr string }{
		{"valid prefix", `["10.0.0.0/8"]`, ""},
		{"bad prefix", `["10.0.0.0/33"]`, "rider anonymized relay.addresses.allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, fmt.Appendf(nil, body, tc.entries), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestLoadConfig_UnknownFieldRejected: a schema typo must fail the load — a
// silently dropped acl / relay deny list reads as "configuration loaded
// successfully" while the setting never applied.
func TestLoadConfig_UnknownFieldRejected(t *testing.T) {
	for _, tc := range []struct{ name, cfg, wantErr string }{
		{"top level", `{"upstreams":[{"address":"8.8.8.8:53"}],"listenrs":[]}`, `"listenrs"`},
		{"nested acl", `{"server":{"acl":{"alow":["10.0.0.0/8"]}}}`, `"alow"`},
		{"ecs block", `{"server":{"features":{"ecs":{"ipv4":"auto","autodetect_url":"x"}}}}`, `"autodetect_url"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestLoadConfig_TrailingDocumentRejected: Decode reads one JSON value; a
// second document after it is never examined, so a key the strict gate would
// reject rides in unseen — and half the operator's config is silently dropped.
func TestLoadConfig_TrailingDocumentRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	body := `{"server":{"listeners":[{"proto":"udp","port":"53535"}]},"upstreams":[{"address":"203.0.113.1:53","proto":"udp"}]}` +
		"\n" + `{"upstreams":[{"address":"198.51.100.1:53","proto":"udp"}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "multiple JSON values") {
		t.Fatalf("err = %v, want a trailing-document rejection", err)
	}
}

// TestValidateConfig_PrivacyProfile: the profile is an enum, and strict (the
// default) never admits skip_tls_verify — a typo must not quietly behave as
// opportunistic (RFC 8310 §5/§6).
func TestValidateConfig_PrivacyProfile(t *testing.T) {
	const body = `{"server":{"listeners":[{"proto":"udp","port":"53535"}]},"upstreams":[{"address":"203.0.113.1:853","proto":"tls","server_name":"dns.example.net"%s}]}`
	for _, tc := range []struct{ name, fields, wantErr string }{
		{"strict without skip", `,"privacy_profile":"strict"`, ""},
		{"opportunistic with skip", `,"privacy_profile":"opportunistic","skip_tls_verify":true`, ""},
		{"default with skip", `,"skip_tls_verify":true`, `skip_tls_verify requires privacy_profile="opportunistic"`},
		{"strict with skip", `,"privacy_profile":"strict","skip_tls_verify":true`, `skip_tls_verify requires privacy_profile="opportunistic"`},
		{"typo case", `,"privacy_profile":"Strict"`, `privacy_profile must be "strict" or "opportunistic"`},
		{"unknown", `,"privacy_profile":"paranoid"`, `privacy_profile must be "strict" or "opportunistic"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, fmt.Appendf(nil, body, tc.fields), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestValidateConfig_LatencyProbeDNS: the dns / dns-tcp probe steps the
// engine implements are accepted by the config surface.
func TestValidateConfig_LatencyProbeDNS(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := `{"server":{"features":{"latency_probe":[{"proto":"dns"},{"proto":"dns-tcp","port":53},{"proto":"udp","port":53000}]}}}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	steps := loaded.Server.Features.LatencyProbe
	if len(steps) != 3 || steps[0].Port != DefaultProbePortDNS || steps[1].Port != 53 || steps[2].Port != 53000 {
		t.Fatalf("probe steps = %+v, want dns(53) dns-tcp(53) udp(53000)", steps)
	}
}

// TestValidateConfig_ODoHSingleSiteRejected pins the ODoH TLS family's
// one-site rule: a standalone odoh entry and an odoh rider on the DoH
// listener are mutually exclusive — two sites would silently race for one
// family's handler wiring.
func TestValidateConfig_ODoHSingleSiteRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"odoh","port":"8443"},{"proto":"https","port":"443","riders":[{"name":"odoh","mode":"dual"}]}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "one TLS-family site") {
		t.Errorf("expected ODoH single-site rejection, got: %v", err)
	}
}

// TestValidateConfig_EncryptedUDPNotOnPort53 pins RFC 9250 §4.1.1 ("DoQ
// connections MUST NOT use UDP port 53") and RFC 8094 §3 (the same for
// DTLS): port 53 stays cleartext DNS.  The form "053" binds the same port
// and must not slip past.
func TestValidateConfig_EncryptedUDPNotOnPort53(t *testing.T) {
	for _, tc := range []struct{ proto, port string }{
		{"quic", "53"},
		{"quic", "053"},
		{"dtls", "53"},
		// HTTP/3 initials are byte-identical QUIC and DTLCP is the DTLS
		// record shape — the same plain-port confusion applies.
		{"http3", "53"},
		{"dtlcp", "53"},
	} {
		tmpDir := t.TempDir()
		path := filepath.Join(tmpDir, "config.json")
		cfg := `{"server":{"listeners":[{"proto":"` + tc.proto + `","port":"` + tc.port + `"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		if err == nil || !strings.Contains(err.Error(), "reserved for plain DNS") {
			t.Errorf("%s listener on port %s: err = %v, want the port-53 rejection", tc.proto, tc.port, err)
		}
	}
}

// TestValidateConfig_HTTPSUpstreamPlainSchemeRejected pins the DoH/DoH3
// scheme gate: an http:// upstream would silently bypass net/http's custom
// DialTLSContext and query in plaintext.
func TestValidateConfig_HTTPSUpstreamPlainSchemeRejected(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")
	cfg := `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},"upstreams":[{"address":"http://dns.example.com/dns-query","proto":"https","server_name":"dns.example.com"}]}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "must be an https URL") {
		t.Errorf("expected non-https scheme rejection, got: %v", err)
	}
}

// TestValidateConfig_Port443Matrix pins the shared-port rule for every
// subset of the 443-family listeners (HTTPS, HTTPoverTLCP, DNSCrypt, ODoH):
// ODoH rides the DoH listeners, so it may share their port in any
// combination.  The rejected shapes predate ODoH — DNSCrypt's TCP side is
// demuxed only by the HTTPS-anchored group, so without HTTPS it cannot share
// with HTTPoverTLCP or ODoH.
func TestValidateConfig_Port443Matrix(t *testing.T) {
	const port = "443"
	// One bit per listener; port stays out of the block — a line above the
	// iota shifts every bit and silently drops the last listener from the
	// loop.
	const (
		https    = 1 << iota // HTTPS (DoH over TLS)
		httpTLCP             // HTTPoverTLCP
		dnscrypt             // DNSCrypt (TCP + UDP)
		odoh                 // ODoH
	)
	if odoh != 1<<3 {
		t.Fatalf("odoh bit = %d, want %d — every listener must be in the matrix", odoh, 1<<3)
	}
	name := func(bit int) string {
		switch bit {
		case https:
			return "https"
		case httpTLCP:
			return "http-tlcp"
		case dnscrypt:
			return "dnscrypt"
		default:
			return "odoh"
		}
	}
	for mask := 1; mask < odoh<<1; mask++ {
		var enabled []string
		for _, bit := range []int{https, httpTLCP, dnscrypt, odoh} {
			if mask&bit != 0 {
				enabled = append(enabled, name(bit))
			}
		}
		// ODoH rides when HTTPS is present (explicit rider mount on the
		// DoH listener) and is a standalone TCP listener otherwise.
		listeners := []any{}
		if mask&https != 0 {
			l := map[string]any{"proto": "https", "port": port}
			if mask&odoh != 0 {
				l["riders"] = []any{map[string]any{"name": "odoh"}}
			}
			listeners = append(listeners, l)
		} else if mask&odoh != 0 {
			listeners = append(listeners, map[string]any{"proto": "odoh", "port": port})
		}
		if mask&httpTLCP != 0 {
			listeners = append(listeners, map[string]any{"proto": "http-tlcp", "port": port})
		}
		if mask&dnscrypt != 0 {
			listeners = append(listeners, map[string]any{"proto": "dnscrypt", "port": port})
		}
		cert := map[string]any{
			"domain": "test.example.com",
			"tls":    map[string]any{"self_signed": true},
			"tlcp":   map[string]any{"self_signed": true},
		}
		if mask&dnscrypt != 0 {
			cert["dnscrypt"] = map[string]any{
				"private_key": "1A58FB447665ABF7FEA009B2750A9AB8528B2269CCB443192E82F4029C79592354FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B",
				"public_key":  "54FFA8CCFC7CA6AC94EB30FE97AE1A647FFF14E7ECD360CA5AE65C111F2C237B",
			}
		}
		cfg, err := json.Marshal(map[string]any{
			"server":    map[string]any{"listeners": listeners, "certificate": cert},
			"upstreams": []any{map[string]any{"address": "8.8.8.8:53"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, cfg, 0o600); err != nil {
			t.Fatal(err)
		}

		_, err = LoadConfig(path)
		label := strings.Join(enabled, "+")
		t.Logf("%-18s err=%v", label, err)
		// Without HTTPS anchoring the shared group, any two TCP-side
		// listeners on 443 conflict — including the odoh standalone
		// entry beside http-tlcp (an odoh rider on that listener is the
		// way to serve ODoH over TLCP).
		tcpPeers := 0
		for _, bit := range []int{httpTLCP, dnscrypt, odoh} {
			if mask&bit != 0 {
				tcpPeers++
			}
		}
		switch {
		case mask&https == 0 && tcpPeers >= 2:
			if err == nil || !strings.Contains(err.Error(), "cannot share") {
				t.Errorf("%s: err = %v, want a port conflict (no HTTPS to anchor the shared group)", label, err)
			}
		case err != nil:
			t.Errorf("%s: unexpected error: %v", label, err)
		}
	}
}

// TestValidateConfig_ODoHPortConflicts pins where the standalone ODoH
// listener may NOT bind (the descriptor table admits no demux partner for
// it on TCP), and that the rider mounts express the riding forms.
func TestValidateConfig_ODoHPortConflicts(t *testing.T) {
	const certs = `"certificate":{"domain":"test.example.com","tls":{"self_signed":true},"tlcp":{"self_signed":true}}`
	build := func(pprof, listeners string) string {
		return `{"server":{"pprof":"` + pprof + `","listeners":[` + listeners + `],` + certs + `},"upstreams":[{"address":"8.8.8.8:53"}]}`
	}
	tests := []struct {
		name    string
		pprof   string
		listen  string
		wantErr string
	}{
		{"dedicated port", "", `{"proto":"odoh","port":"8443"}`, ""},
		{"ODoH beside DoT", "", `{"proto":"tls","port":"853"},{"proto":"odoh","port":"8443"}`, ""},
		{"ODoH on the DoT port", "", `{"proto":"tls","port":"853"},{"proto":"odoh","port":"853"}`, "cannot share"},
		{"ODoH on the plain TCP port", "", `{"proto":"tcp","port":"53"},{"proto":"odoh","port":"53"}`, "cannot share"},
		{"ODoH on the pprof port", "6060", `{"proto":"odoh","port":"6060"}`, "cannot share"},
		{"DoT on a shared group port", "", `{"proto":"tls","port":"443"},{"proto":"https","port":"443"},{"proto":"http-tlcp","port":"443"}`, "cannot share"},
		{"ODoH beside DoQ (different socket)", "", `{"proto":"quic","port":"443"},{"proto":"odoh","port":"443"}`, ""},
		{"ODoH beside DoH3 (different socket)", "", `{"proto":"http3","port":"443"},{"proto":"odoh","port":"443"}`, ""},
		{"ODoH on the DoH-TLCP port without HTTPS", "", `{"proto":"http-tlcp","port":"443"},{"proto":"odoh","port":"443"}`, "cannot share"},
		{"odoh rider on DoH", "", `{"proto":"https","port":"443","riders":[{"name":"odoh"}]}`, ""},
		{"odoh rider on DoH3", "", `{"proto":"http3","port":"443","riders":[{"name":"odoh"}]}`, ""},
		{"odoh rider on HTTP-TLCP", "", `{"proto":"http-tlcp","port":"443","riders":[{"name":"odoh"}]}`, ""},
		{"odoh rider on DoT", "", `{"proto":"tls","port":"853","riders":[{"name":"odoh"}]}`, "not supported"},
		{"unknown proto", "", `{"proto":"bogus"}`, "unknown proto"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			cfg := build(tc.pprof, tc.listen)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestValidateConfig_ODoHTLCPUpstream pins the odoh-tlcp upstream protocol:
// an https URL and server_name like every secure transport, and the same
// relay template rules as odoh.
func TestValidateConfig_ODoHTLCPUpstream(t *testing.T) {
	const (
		head = `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"test.example.com"}},`
		body = `"upstreams":[{"address":"%s","proto":"odoh-tlcp","server_name":"odoh.example.com"%s}]}`
	)
	tests := []struct {
		name    string
		address string
		extra   string
		wantErr string
	}{
		{"direct", "https://odoh.example.com/dns-query", "", ""},
		{"via relay", "https://odoh.example.com/dns-query", `,"relay":"https://relay.example.com/proxy{?targethost,targetpath}"`, ""},
		{"relay without targetpath", "https://odoh.example.com/dns-query", `,"relay":"https://relay.example.com/proxy{?targethost}"`, "relay"},
		{"host:port address", "odoh.example.com:443", "", "must be an https URL"},
		{"http scheme", "http://odoh.example.com/dns-query", "", "must be an https URL"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			cfg := head + fmt.Sprintf(body, tc.address, tc.extra)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// ── ODoH stamps: the target stamp is the URL; a relay stamp ahead of it is the
// relay template (sdns://<relay>/<target>).

func TestResolveStamp_ODoHTarget(t *testing.T) {
	stamp := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoODoHTarget,
		ProviderName: "odoh.example.com",
		Path:         "/dns-query",
	}
	server := &UpstreamServer{Address: stamp.String()}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoODoH {
		t.Errorf("ODoH stamp protocol = %q, want %q", server.Protocol, ProtoODoH)
	}
	if server.Address != "https://odoh.example.com/dns-query" {
		t.Errorf("ODoH stamp address = %q, want the built https:// URL", server.Address)
	}
	if server.ServerName != "odoh.example.com" {
		t.Errorf("ODoH stamp server_name = %q, want the provider hostname", server.ServerName)
	}
	if server.Relay != "" {
		t.Errorf("plain target stamp relay = %q, want empty", server.Relay)
	}
}

// A stamp's provider name carries its port ("host:port", and Quad9's DoH
// stamp carries ":443"); a certificate is issued for the hostname alone.
func TestResolveStamp_ServerNameDropsPort(t *testing.T) {
	tests := []struct {
		name  string
		stamp *zstamp.DNSStamp
		want  string
	}{
		{"DoH with an explicit default port", &zstamp.DNSStamp{Proto: zstamp.ProtoDOH, Address: "9.9.9.9:443", ProviderName: "dns.quad9.net:443", Path: "/dns-query"}, "dns.quad9.net"},
		{"DoH on another port", &zstamp.DNSStamp{Proto: zstamp.ProtoDOH, Address: "9.9.9.9:8443", ProviderName: "dns.quad9.net:8443", Path: "/dns-query"}, "dns.quad9.net"},
		{"DoT", &zstamp.DNSStamp{Proto: zstamp.ProtoDOT, Address: "9.9.9.9:853", ProviderName: "dns.quad9.net:853"}, "dns.quad9.net"},
		{"ODoH target with a port", &zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com:8443", Path: "/dns-query"}, "odoh.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := &UpstreamServer{Address: tc.stamp.String()}
			if err := resolveStamp(server, 0, "upstreams"); err != nil {
				t.Fatalf("resolveStamp: %v", err)
			}
			if server.ServerName != tc.want {
				t.Errorf("server_name = %q, want %q", server.ServerName, tc.want)
			}
		})
	}
}

func TestResolveStamp_ODoHRelayTarget(t *testing.T) {
	target := &zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com", Path: "/dns-query"}
	relay := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoODoHRelay,
		Address:      "1.2.3.4:8443",
		ProviderName: "relay.example.com",
		Path:         "/proxy",
	}
	stamped := relay.String() + "/" + strings.TrimPrefix(target.String(), "sdns://")
	server := &UpstreamServer{Address: stamped}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoODoH {
		t.Errorf("protocol = %q, want %q", server.Protocol, ProtoODoH)
	}
	if server.Address != "https://odoh.example.com/dns-query" {
		t.Errorf("address = %q, want the target URL", server.Address)
	}
	wantRelay := "https://relay.example.com:8443/proxy{?targethost,targetpath}"
	if server.Relay != wantRelay {
		t.Errorf("relay = %q, want %q", server.Relay, wantRelay)
	}

	// An explicit relay wins over the stamp's.
	explicit := "https://my.relay/proxy{?targethost,targetpath}"
	server = &UpstreamServer{Address: stamped, Relay: explicit}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("explicit relay: resolveStamp: %v", err)
	}
	if server.Relay != explicit {
		t.Errorf("relay = %q, want the explicit %q", server.Relay, explicit)
	}
}

func TestResolveStamp_ODoHTransportChoice(t *testing.T) {
	stamp := &zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com"}
	for _, proto := range []string{ProtoODoHTLCP, ProtoODoH3} {
		server := &UpstreamServer{Address: stamp.String(), Protocol: proto}
		if err := resolveStamp(server, 0, "upstreams"); err != nil {
			t.Fatalf("protocol %q: resolveStamp: %v", proto, err)
		}
		if server.Protocol != proto {
			t.Errorf("protocol = %q, want the explicit %q", server.Protocol, proto)
		}
	}
	server := &UpstreamServer{Address: stamp.String(), Protocol: ProtoHTTPS}
	if err := resolveStamp(server, 0, "upstreams"); err == nil {
		t.Error("explicit protocol https on an ODoH target stamp must not resolve")
	}
}

func TestResolveStamp_RelayStampsRejected(t *testing.T) {
	odohRelay := &zstamp.DNSStamp{Proto: zstamp.ProtoODoHRelay, Address: "1.2.3.4:8443", ProviderName: "relay.example.com", Path: "/proxy"}
	cryptRelay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	tests := []struct {
		name    string
		address string
		want    string
	}{
		{"relay alone", odohRelay.String(), "names no upstream"},
		{"DNSCrypt relay alone", cryptRelay.String(), "names no upstream"},
		{"ODoH relay ahead of a DoH server", odohRelay.String() + "/" + strings.TrimPrefix(
			(&zstamp.DNSStamp{Proto: zstamp.ProtoDOH, Address: "1.2.3.4:443", ProviderName: "doh.example.com"}).String(), "sdns://"), "does not apply"},
		{"DNSCrypt relay ahead of an ODoH target", cryptRelay.String() + "/" + strings.TrimPrefix(
			(&zstamp.DNSStamp{Proto: zstamp.ProtoODoHTarget, ProviderName: "odoh.example.com"}).String(), "sdns://"), "does not apply"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := resolveStamp(&UpstreamServer{Address: tc.address}, 0, "upstreams")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("resolveStamp() error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// sdns://<dnscrypt-relay>/<dnscrypt-server> is Anonymized DNSCrypt: the
// relay's address becomes anonymized_relay.
func TestResolveStamp_DNSCryptRelayTarget(t *testing.T) {
	target := &zstamp.DNSStamp{
		Proto:        zstamp.ProtoDNSCrypt,
		Address:      "1.2.3.4:8443",
		ProviderName: "2.dnscrypt-cert.example.com",
		PublicKey:    []byte("0123456789abcdef0123456789abcdef"),
	}
	relay := &zstamp.DNSStamp{Proto: zstamp.ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
	server := &UpstreamServer{Address: relay.String() + "/" + strings.TrimPrefix(target.String(), "sdns://")}
	if err := resolveStamp(server, 0, "upstreams"); err != nil {
		t.Fatalf("resolveStamp: %v", err)
	}
	if server.Protocol != ProtoDNSCrypt {
		t.Errorf("protocol = %q, want %q", server.Protocol, ProtoDNSCrypt)
	}
	if server.Address != "1.2.3.4:8443" {
		t.Errorf("address = %q, want the target stamp address", server.Address)
	}
	if server.ServerName != "2.dnscrypt-cert.example.com" {
		t.Errorf("server_name = %q", server.ServerName)
	}
	if server.PublicKey == "" {
		t.Error("public_key not populated from the target stamp")
	}
	if server.Relay != "5.6.7.8:5443" {
		t.Errorf("anonymized_relay = %q, want the relay stamp address", server.Relay)
	}
}

// The key rotation knobs accept Go durations above the floor and reject
// anything a ticker cannot honor.
func TestValidateConfig_ODoHKeyRotation(t *testing.T) {
	const body = `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"odoh","port":"8443","mode":"target"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true},"odoh":{"key_rotation_%s":"%s"}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	tests := []struct {
		name, field, value, wantErr string
	}{
		{"period ok", "period", "168h", ""},
		{"period at the floor", "period", "1m", ""},
		{"period below the floor", "period", "30s", "at least 1m0s"},
		{"period negative", "period", "-5m", "at least 1m0s"},
		{"period not a duration", "period", "weekly", "must be a duration"},
		{"overlap ok", "overlap", "24h", ""},
		{"overlap below the floor", "overlap", "0", "at least 1m0s"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			cfg := fmt.Sprintf(body, tc.field, tc.value)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// The DNSCrypt rotation period follows the same duration floor as the ODoH
// rotation knobs; empty keeps the reference 8h interval.
func TestValidateConfig_DNSCryptKeyRotation(t *testing.T) {
	const body = `{"server":{"listeners":[{"proto":"udp","port":"53535"},{"proto":"dnscrypt","port":"8443"}],"certificate":{"domain":"test.example.com","tls":{"self_signed":true},"dnscrypt":{"public_key":"1498ACC39ABEA9A0102FA655DA6BE74084CEF4AFC9992E43FDAE364ED156DE53","private_key":"34E2546B6F4C1FCE695E0C62DD3D74D39CEA52C70A283E7615EF4B67F82178D51A10FA5B04BC9188691C303960080BC93CCE83E7BC922AA5E59C49C34D675074","key_rotation_period":"%s"}}},"upstreams":[{"address":"8.8.8.8:53"}]}`
	tests := []struct {
		name, value, wantErr string
	}{
		{"default", "", ""},
		{"ok", "4h", ""},
		{"at the certificate validity", "24h", ""},
		{"below the floor", "10s", "at least 1m0s"},
		{"above the certificate validity", "25h", "must not exceed the certificate validity 24h0m0s"},
		{"not a duration", "tomorrow", "must be a duration"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			cfg := fmt.Sprintf(body, tc.value)
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

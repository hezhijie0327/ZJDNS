package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestECSConfig_Prefix pins the maximum cacheable prefix length: omitted or
// 0 keeps the RFC 7871 §11 recommendation, a configured value wins, and
// out-of-range values — or a prefix without any subnet — are rejected.
func TestECSConfig_Prefix(t *testing.T) {
	zero := ECSConfig{}
	if v4, v6 := zero.SourcePrefixV4(), zero.SourcePrefixV6(); v4 != DefaultECSv4Len || v6 != DefaultECSv6Len {
		t.Errorf("unconfigured scope = /%d, /%d — want the §11 recommendation /%d, /%d", v4, v6, DefaultECSv4Len, DefaultECSv6Len)
	}

	var fromJSON ECSConfig
	if err := json.Unmarshal([]byte(`{"ipv4":"auto","ipv6":"auto","ipv4_prefix":20}`), &fromJSON); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if fromJSON.IPv4Prefix != 20 || fromJSON.IPv6Prefix != 0 {
		t.Fatalf("prefixes after unmarshal = %d, %d — want 20, 0", fromJSON.IPv4Prefix, fromJSON.IPv6Prefix)
	}
	if v4, v6 := fromJSON.SourcePrefixV4(), fromJSON.SourcePrefixV6(); v4 != 20 || v6 != DefaultECSv6Len {
		t.Errorf("scope = /%d, /%d — want /20 (configured) and /%d (default)", v4, v6, DefaultECSv6Len)
	}
	wire, err := json.Marshal(fromJSON)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(wire), `"ipv4_prefix":20`) || strings.Contains(string(wire), `"ipv6_prefix"`) {
		t.Errorf("marshal = %s — want the configured prefix and no zero ipv6_prefix", wire)
	}

	for _, bad := range []ECSConfig{
		{IPv4: "auto", IPv4Prefix: 33},
		{IPv4: "auto", IPv4Prefix: -1},
		{IPv6: "auto", IPv6Prefix: 129},
		{IPv6: "auto", IPv6Prefix: -8},
		{IPv4Prefix: 24},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want a rejection", bad)
		}
	}
	if err := (ECSConfig{IPv4: "auto", IPv6Prefix: 128}).Validate(); err != nil {
		t.Errorf("the widest legal ipv6_prefix rejected: %v", err)
	}
}

// TestValidateConfig_ECSPrefixRejected pins the loader gate: a prefix block
// without a subnet, or an out-of-range one, fails startup instead of being
// dropped as "ECS off".
func TestValidateConfig_ECSPrefixRejected(t *testing.T) {
	for _, block := range []string{`{"ipv4_prefix":24}`, `{"ipv4":"auto","ipv4_prefix":33}`} {
		path := filepath.Join(t.TempDir(), "config.json")
		cfg := `{"server":{"features":{"ecs":` + block + `}},"upstreams":[{"proto":"recursive"}]}`
		if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		if err == nil || !strings.Contains(err.Error(), "ecs") {
			t.Errorf("ecs %s: err = %v, want an ecs rejection", block, err)
		}
	}
}

// TestECSScope pins the published pair the outbound query and the cache key
// read: the RFC defaults until a handler publishes its configuration, and
// back to the defaults when that configuration sets no prefix.
func TestECSScope(t *testing.T) {
	v4, v6 := ECSScope()
	t.Cleanup(func() { SetECSScope(ECSConfig{IPv4Prefix: int(v4), IPv6Prefix: int(v6)}) })

	SetECSScope(ECSConfig{})
	if v4, v6 := ECSScope(); v4 != DefaultECSv4Len || v6 != DefaultECSv6Len {
		t.Errorf("default scope = /%d, /%d — want /%d, /%d", v4, v6, DefaultECSv4Len, DefaultECSv6Len)
	}
	SetECSScope(ECSConfig{IPv4: "auto", IPv4Prefix: 16, IPv6: "auto", IPv6Prefix: 48})
	if v4, v6 := ECSScope(); v4 != 16 || v6 != 48 {
		t.Errorf("published scope = /%d, /%d — want /16, /48", v4, v6)
	}
	SetECSScope(ECSConfig{IPv4: "auto", IPv4Prefix: 32, IPv6: "auto", IPv6Prefix: 128})
	if v4, v6 := ECSScope(); v4 != 32 || v6 != 128 {
		t.Errorf("full-width scope = /%d, /%d — want /32, /128 (no truncation at 24/56)", v4, v6)
	}
}

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
)

// ECSOption represents an EDNS Client Subnet option with address and prefix
// information.
type ECSOption struct {
	Address      net.IP
	Family       uint16
	SourcePrefix uint8
	ScopePrefix  uint8
}

// ECSConfig holds the ECS configuration for IPv4 and IPv6: the default
// subnets and the maximum cacheable prefix length per family.
type ECSConfig struct {
	IPv4          string
	IPv6          string
	AutoDetectURL string `json:"auto_detect_url,omitzero"` // optional custom URL for auto-detection
	// IPv4Prefix / IPv6Prefix are the maximum cacheable prefix length per
	// family (RFC 7871 §7.1.1): the SOURCE PREFIX-LENGTH an "auto" or
	// bare-IP default carries, and the cap applied to a client's option on
	// the outbound query and on the cache key.  0 (omitted) keeps the §11
	// recommendation (/24 IPv4, /56 IPv6); a CIDR default keeps its own
	// length.  A shorter value trades answer precision for cache hit rate
	// and client privacy (§11: an ISP that knows its /20s may use 20).
	IPv4Prefix int `json:"ipv4_prefix,omitzero"`
	IPv6Prefix int `json:"ipv6_prefix,omitzero"`
}

// ECSModeAuto is the sentinel value for auto-detection of ECS subnets.
const ECSModeAuto = "auto"

// ecsScope is the process-wide pair of maximum cacheable prefix lengths
// (v4 | v6<<8).  The EDNS handler's constructor publishes it from the
// validated configuration; the outbound query (edns) and the cache key (cache)
// both read it, so the two can never disagree — RFC 7871 §7.1.1 clamps the
// outgoing SOURCE PREFIX-LENGTH to exactly the length the cache keys on.
var ecsScope = newECSScope(DefaultECSv4Len, DefaultECSv6Len)

// SourcePrefixV4 returns the maximum cacheable IPv4 prefix length: the
// configured ipv4_prefix, else the RFC 7871 §11 recommendation.
func (c ECSConfig) SourcePrefixV4() uint8 {
	if c.IPv4Prefix > 0 {
		return uint8(c.IPv4Prefix) //nolint:gosec // G115: validated to 0-32
	}
	return DefaultECSv4Len
}

// SourcePrefixV6 returns the maximum cacheable IPv6 prefix length: the
// configured ipv6_prefix, else the RFC 7871 §11 recommendation.
func (c ECSConfig) SourcePrefixV6() uint8 {
	if c.IPv6Prefix > 0 {
		return uint8(c.IPv6Prefix) //nolint:gosec // G115: validated to 0-128
	}
	return DefaultECSv6Len
}

// SetECSScope publishes the maximum cacheable prefix lengths of ecs.
func SetECSScope(ecs ECSConfig) {
	ecsScope.Store(uint32(ecs.SourcePrefixV4()) | uint32(ecs.SourcePrefixV6())<<8)
}

// ECSScope returns the published maximum cacheable prefix lengths for IPv4
// and IPv6.
func ECSScope() (v4, v6 uint8) {
	s := ecsScope.Load()
	return uint8(s), uint8(s >> 8) //nolint:gosec // G115: the packed low and high bytes
}

func newECSScope(v4, v6 uint8) *atomic.Uint32 {
	s := new(atomic.Uint32)
	s.Store(uint32(v4) | uint32(v6)<<8)
	return s
}

// Normalize masks the Address to the network address based on SourcePrefix,
// ensuring that different IPs within the same subnet produce identical cache keys.
func (e *ECSOption) Normalize() {
	if e == nil || e.Address == nil || e.SourcePrefix == 0 {
		return
	}
	// Clamp an excessive prefix: net.CIDRMask returns nil for prefixes wider
	// than the address (e.g. 33 on an IPv4), silently leaving host bits in
	// the address and breaking the "identical cache keys per subnet" promise.
	if e.SourcePrefix > 128 {
		e.SourcePrefix = 128
	}
	bits := 128
	if e.Address.To4() != nil {
		bits = 32
		if e.SourcePrefix > 32 {
			e.SourcePrefix = 32
		}
	}
	mask := net.CIDRMask(int(e.SourcePrefix), bits)
	if mask != nil {
		// net.ParseIP returns 16-byte IPv4 addresses (e.g. bare literals or
		// auto-detected values) while the IPv4 mask is 4 bytes — Mask then
		// yields nil and the address is silently left unmasked. Normalize
		// IPv4 to its 4-byte form first.
		ip4 := e.Address.To4()
		if ip4 != nil {
			e.Address = ip4
		}
		if masked := e.Address.Mask(mask); masked != nil {
			e.Address = masked
		}
	}
}

// IsEmpty returns true if neither IPv4 nor IPv6 is configured.
func (c ECSConfig) IsEmpty() bool {
	return c.IPv4 == "" && c.IPv6 == ""
}

// HasAuto returns true if either IPv4 or IPv6 is set to the auto-detection
// value.
func (c ECSConfig) HasAuto() bool {
	return IsAutoECSValue(c.IPv4) || IsAutoECSValue(c.IPv6)
}

// Validate checks that the ECS configuration contains valid subnet values.
// A prefix clamp without a subnet is rejected deliberately (pinned by
// TestValidateConfig_ECSPrefixRejected): it would enable the handler with
// no way to derive options for address-less clients — failing loud beats a
// silently-degraded ECS handler.
func (c ECSConfig) Validate() error {
	if c.IPv4 == "" && c.IPv6 == "" {
		return errors.New("ecs must specify ipv4 and/or ipv6")
	}
	if c.IPv4 != "" {
		if err := validateECSConfigValue(c.IPv4); err != nil {
			return fmt.Errorf("invalid ecs.ipv4: %w", err)
		}
	}
	if c.IPv6 != "" {
		if err := validateECSConfigValue(c.IPv6); err != nil {
			return fmt.Errorf("invalid ecs.ipv6: %w", err)
		}
	}
	if c.IPv4Prefix < 0 || c.IPv4Prefix > 32 {
		return fmt.Errorf("ecs.ipv4_prefix must be between 0 and 32, got %d", c.IPv4Prefix)
	}
	if c.IPv6Prefix < 0 || c.IPv6Prefix > 128 {
		return fmt.Errorf("ecs.ipv6_prefix must be between 0 and 128, got %d", c.IPv6Prefix)
	}
	return nil
}

// UnmarshalJSON implements json.Unmarshaler for ECSConfig.
func (c *ECSConfig) UnmarshalJSON(data []byte) error {
	if len(data) == 0 || string(data) == "null" {
		return nil
	}
	if data[0] != '{' {
		return errors.New("ecs must be an object")
	}
	var aux struct {
		IPv4          string `json:"ipv4"`
		IPv6          string `json:"ipv6"`
		AutoDetectURL string `json:"auto_detect_url"`
		IPv4Prefix    int    `json:"ipv4_prefix"`
		IPv6Prefix    int    `json:"ipv6_prefix"`
	}
	if err := decodeStrict(data, &aux); err != nil {
		return fmt.Errorf("ecs: %w", err)
	}
	c.IPv4 = strings.TrimSpace(aux.IPv4)
	c.IPv6 = strings.TrimSpace(aux.IPv6)
	c.AutoDetectURL = strings.TrimSpace(aux.AutoDetectURL)
	c.IPv4Prefix, c.IPv6Prefix = aux.IPv4Prefix, aux.IPv6Prefix
	return nil
}

// MarshalJSON implements json.Marshaler for ECSConfig.
func (c ECSConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		IPv4          string `json:"ipv4,omitzero"`
		IPv6          string `json:"ipv6,omitzero"`
		AutoDetectURL string `json:"auto_detect_url,omitzero"`
		IPv4Prefix    int    `json:"ipv4_prefix,omitzero"`
		IPv6Prefix    int    `json:"ipv6_prefix,omitzero"`
	}{
		IPv4:          c.IPv4,
		IPv6:          c.IPv6,
		AutoDetectURL: c.AutoDetectURL,
		IPv4Prefix:    c.IPv4Prefix,
		IPv6Prefix:    c.IPv6Prefix,
	})
}

// IsAutoECSValue reports whether an ECS value is the auto-detection sentinel.
func IsAutoECSValue(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), ECSModeAuto)
}

func validateECSConfigValue(value string) error {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == ECSModeAuto {
		return nil
	}
	if _, _, err := net.ParseCIDR(value); err == nil {
		return nil
	}
	if net.ParseIP(value) != nil {
		return nil
	}
	return fmt.Errorf("invalid ECS subnet value: %s", value)
}

// IsValid reports whether the ECS option is well-formed per RFC 7871 §6.
func (e *ECSOption) IsValid() bool {
	if e == nil {
		return true
	}
	if e.Family != 0 && e.Family != 1 && e.Family != 2 {
		return false
	}
	if e.SourcePrefix > 32 && e.Family == 1 {
		return false
	}
	if e.SourcePrefix > 128 && e.Family == 2 {
		return false
	}
	if e.Family == 0 {
		return e.SourcePrefix == 0 && len(e.Address) == 0
	}
	// RFC 7871 §6: a family-1 address is 4 octets — a 16-byte v4-mapped
	// representation (net.ParseIP of an IPv4 literal) is malformed, and a
	// 5-15 byte prefix roundup is not a valid IPv4 address either.  A /0
	// source prefix carries no address bytes at all.
	if e.Family == 1 {
		return len(e.Address) == net.IPv4len ||
			(e.SourcePrefix == 0 && len(e.Address) == 0)
	}
	// RFC 7871 §6: a family-2 address is 16 octets — the wire parser pads
	// the ADDRESS to the family width, so anything longer (e.g. 18 bytes of
	// trailing junk for a /124) is malformed exactly like a 5-byte family-1
	// address.  A /0 source prefix carries no address bytes at all.
	return len(e.Address) == net.IPv6len ||
		(e.SourcePrefix == 0 && len(e.Address) == 0)
}

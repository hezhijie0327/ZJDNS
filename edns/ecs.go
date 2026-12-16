package edns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ECSOption is an alias for config.ECSOption, kept here for compatibility
// with packages that already depend on the edns package.
type ECSOption = config.ECSOption

// ECS prefix length constants.
const (
	// DefaultECSv4Len / DefaultECSv6Len are the RFC 7871 §11 recommendation
	// (/24 IPv4, /56 IPv6) — the scope in effect until a configured
	// ecs.ipv4_prefix / ipv6_prefix publishes another one
	// (config.SetECSScope; read on the hot paths through config.ECSScope).
	DefaultECSv4Len = config.DefaultECSv4Len
	DefaultECSv6Len = config.DefaultECSv6Len
	DefaultECSScope = 0
)

// newECS builds the option for ip at the maximum cacheable prefix length of
// its family (RFC 7871 §7.1.1): FAMILY follows the address, never the query
// type, and ADDRESS is masked to the prefix.
func newECS(ip net.IP) *ECSOption {
	v4, v6 := config.ECSScope()
	ecs := &ECSOption{Family: uint16(dnsutil.IPv4Family), SourcePrefix: v4, ScopePrefix: DefaultECSScope, Address: ip}
	if ip.To4() == nil {
		ecs.Family, ecs.SourcePrefix = uint16(dnsutil.IPv6Family), v6
	}
	ecs.Normalize()
	return ecs
}

// ParseFromDNS extracts the ECS option from a DNS message's OPT record.
func (h *Handler) ParseFromDNS(msg *dns.Msg) *ECSOption {
	if h == nil || msg == nil {
		return nil
	}
	for _, rr := range msg.Pseudo {
		if subnet, ok := rr.(*dns.SUBNET); ok {
			ecs := &ECSOption{
				Family:       subnet.Family,
				SourcePrefix: subnet.Netmask,
				ScopePrefix:  subnet.Scope,
				Address:      netipToIP(subnet.Address),
			}
			ecs.Normalize()
			return ecs
		}
	}
	return nil
}

// ECSForClient returns the default ECS option for a client that did not
// supply one, per RFC 7871 §7.1.1: FAMILY always follows the client
// address, never the query type. A public client IP derives the ADDRESS
// directly (truncated to the maximum cacheable prefix of its family); a
// private, loopback or link-local client keeps its address family but takes
// the ADDRESS from the configured egress subnet of that family; a nil client
// IP (unix-domain / internal callers — address acquisition failed) falls
// back to the same egress pick, IPv4 slot first. An empty config means
// ECS fully off.
func (h *Handler) ECSForClient(clientIP net.IP) *ECSOption {
	if h == nil || h.defaultECSConfig.IsEmpty() {
		return nil
	}
	if isPublicClientIP(clientIP) {
		return newECS(clientIP)
	}
	return h.egressECS(clientIP)
}

// SetDetectDial routes ECS auto-detection through dial — the outbound proxy
// the upstreams use — so the detected egress is the one queries leave from;
// a proxied deployment would otherwise advertise its direct route's subnet.
// Call it before the server starts (the detector runs in the background
// refresh); nil restores direct dialing.
func (h *Handler) SetDetectDial(dial func(ctx context.Context, network, addr string) (net.Conn, error)) {
	h.detector.DialContext = dial
}

// egressECS picks the configured egress option for the client's address
// family — falling back to the other family's slot when the preferred one
// is unset (v6 clients served by the IPv4 egress and vice versa). The
// family comes from the client IP; a nil IP (no family information) falls
// back to the IPv4 slot first.
func (h *Handler) egressECS(clientIP net.IP) *ECSOption {
	v4, v6 := h.defaultECSIPv4.Load(), h.defaultECSIPv6.Load()
	if clientIP == nil || clientIP.To4() != nil {
		if v4 != nil {
			return v4
		}
		return v6
	}
	if v6 != nil {
		return v6
	}
	return v4
}

// isPublicClientIP reports whether the address names a client network an
// authoritative server can tailor against — loopback, RFC 1918 / ULA and
// link-local sources have no authoritative-side mapping.
func isPublicClientIP(ip net.IP) bool {
	return ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()
}

// ShouldRefreshDefaultECS reports whether any ECS value uses auto-detection
// and should be refreshed.
func (h *Handler) ShouldRefreshDefaultECS() bool {
	if h == nil {
		return false
	}
	return h.defaultECSConfig.HasAuto()
}

// RefreshDefaultECS re-evaluates auto-detected ECS values and updates them if
// they changed.
func (h *Handler) RefreshDefaultECS() (options []*ECSOption, updated bool, err error) {
	if h == nil {
		return nil, false, errors.New("EDNS handler is not initialized")
	}
	if h.defaultECSConfig.IsEmpty() {
		return nil, false, nil
	}

	var changed bool
	var changedECS []*ECSOption
	var firstErr error

	if h.defaultECSConfig.IPv4 != "" {
		ecs, err := h.parseECSConfig(h.defaultECSConfig.IPv4, false)
		if err != nil {
			firstErr = fmt.Errorf("refresh IPv4 ECS: %w", err)
		} else if ecs != nil {
			old := h.defaultECSIPv4.Load()
			if !isECSOptionEqual(old, ecs) {
				h.defaultECSIPv4.Store(ecs)
				changed = true
				changedECS = append(changedECS, ecs)
			}
		}
	}
	if h.defaultECSConfig.IPv6 != "" {
		ecs, err := h.parseECSConfig(h.defaultECSConfig.IPv6, true)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("refresh IPv6 ECS: %w", err)
			} else {
				firstErr = fmt.Errorf("%w; refresh IPv6 ECS: %w", firstErr, err)
			}
		} else if ecs != nil {
			old := h.defaultECSIPv6.Load()
			if !isECSOptionEqual(old, ecs) {
				h.defaultECSIPv6.Store(ecs)
				changed = true
				changedECS = append(changedECS, ecs)
			}
		}
	}

	return changedECS, changed, firstErr
}

func isECSOptionEqual(a, b *ECSOption) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Address.Equal(b.Address) && a.Family == b.Family &&
		a.SourcePrefix == b.SourcePrefix && a.ScopePrefix == b.ScopePrefix
}

func (h *Handler) parseECSConfig(subnet string, forceIPv6 bool) (*ECSOption, error) {
	subnet = strings.ToLower(strings.TrimSpace(subnet))
	if subnet == config.ECSModeAuto {
		ecs := h.detectVia(forceIPv6)
		if ecs == nil {
			// A broken/unreachable AutoDetectURL would otherwise leave the
			// default ECS unset forever with no diagnostic.
			return nil, errors.New("ECS auto-detection returned no address")
		}
		return ecs, nil
	}
	if _, ipNet, err := net.ParseCIDR(subnet); err == nil {
		// Mask.Size() always succeeds for a successfully parsed CIDR.
		prefix, _ := ipNet.Mask.Size()
		family := uint16(dnsutil.IPv4Family)
		if ipNet.IP.To4() == nil {
			family = uint16(dnsutil.IPv6Family)
		}
		if forceIPv6 && family == dnsutil.IPv4Family {
			return nil, fmt.Errorf("expected IPv6 ECS value, got IPv4: %s", subnet)
		}
		if !forceIPv6 && family == dnsutil.IPv6Family {
			return nil, fmt.Errorf("expected IPv4 ECS value, got IPv6: %s", subnet)
		}
		ecs := &ECSOption{Family: family, SourcePrefix: uint8(prefix), ScopePrefix: DefaultECSScope, Address: ipNet.IP} //nolint:gosec // G115: CIDR prefix — 0-128 fits uint8
		ecs.Normalize()
		return ecs, nil
	}
	ip := net.ParseIP(subnet)
	if ip == nil {
		return nil, fmt.Errorf("parse IP or CIDR: %s", subnet)
	}
	if forceIPv6 && ip.To4() != nil {
		return nil, fmt.Errorf("expected IPv6 ECS value, got IPv4: %s", subnet)
	}
	if !forceIPv6 && ip.To4() == nil {
		return nil, fmt.Errorf("expected IPv4 ECS value, got IPv6: %s", subnet)
	}
	// A bare IP carries the maximum cacheable prefix of its family.
	return newECS(ip), nil
}

// detectVia resolves ECS options via IP detection.
func (h *Handler) detectVia(forceIPv6 bool) *ECSOption {
	var ip net.IP
	if forceIPv6 {
		ip = h.detector.IPv6()
	} else {
		ip = h.detector.IPv4()
	}
	if ip == nil {
		return nil
	}
	return newECS(ip)
}

// VerifyECSResponse checks that the response ECS matches the query ECS per
// RFC 7871 §7.3. Returns false if FAMILY, SOURCE PREFIX-LENGTH, or ADDRESS
// bits differ — the response MUST be dropped (§7.3; §11.2 gives the birthday rationale).
func VerifyECSResponse(query, response *ECSOption) bool {
	if query == nil || response == nil {
		return true // nothing to verify
	}
	if query.Family != response.Family {
		return false
	}
	if query.SourcePrefix != response.SourcePrefix {
		return false
	}
	if query.SourcePrefix == 0 {
		return true // /0 prefix — no address bits to compare
	}
	// Compare only the significant bits of the address
	addrLen := len(query.Address)
	if addrLen != len(response.Address) {
		return false
	}
	// A wire-supplied SourcePrefix larger than the address width would index
	// past the slice end below; degrade to 'mismatch' instead of panicking.
	// One bound suffices: the SourcePrefix and length equalities checked
	// above make the two sides of the old disjunction equivalent.
	if int(query.SourcePrefix) > addrLen*8 {
		return false
	}
	fullBytes := int(query.SourcePrefix) / 8
	if fullBytes > 0 {
		for i := range fullBytes {
			if query.Address[i] != response.Address[i] {
				return false
			}
		}
	}
	remainBits := int(query.SourcePrefix) % 8
	// The width bound above already implies fullBytes < addrLen whenever a
	// partial byte exists (SourcePrefix ≤ 8·addrLen and not a multiple of 8).
	if remainBits > 0 {
		mask := byte(0xFF << (8 - remainBits))
		if query.Address[fullBytes]&mask != response.Address[fullBytes]&mask {
			return false
		}
	}
	return true
}

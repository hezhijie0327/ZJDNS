// Package edns implements EDNS(0) option handling including ECS, DNS Cookie,
// EDE, and Padding.
package edns

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"zjdns/config"
	"zjdns/internal/ipdetect"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// RequestMeta carries the per-request client identity from a protocol
// listener into the query pipeline.
type RequestMeta struct {
	ClientIP net.IP
	// Ctx is the per-request context for cancellation-aware transports
	// (DoQ passes the QUIC stream context so RFC 9250 §4.3.1 abandonment
	// cancels in-flight resolution).  nil = the handler's lifecycle context.
	Ctx context.Context
	// ClientName is the client-name credential ("" = not presented):
	// the "{endpoint}/{name}" path segment on HTTP-based listeners or the
	// "{name}.{domain}" SNI on TLS/QUIC listeners.
	ClientName string
	IsSecure   bool
	Protocol   string
}

// DNSHandler is the interface protocol listeners use to dispatch incoming
// DNS queries. Defined in the producer package (edns) to avoid import cycles;
// consumers accept this via dependency injection.
type DNSHandler interface {
	ServeDNS(req *dns.Msg, meta *RequestMeta) *dns.Msg
}

// MessageOptions is what ApplyToMessage attaches to a DNS message.  The zero
// value builds a plain response: no options, no padding.
type MessageOptions struct {
	// ECS is the Client-Subnet option to carry (nil = none).
	ECS *ECSOption
	// IsSecure marks a secure-transport peer — padding is sized for the
	// transport (see addPadding).
	IsSecure bool
	// Cookie is the DNS Cookie value to echo ("" = none).
	Cookie string
	// EDE is the Extended DNS Error to attach (nil = none).
	EDE *dns.EDE
	// IsRequest selects the query semantics: DO + CO bits, the ECS source
	// prefix clamp (RFC 7871 §7.1.1) and the request padding block size
	// (RFC 8467).
	IsRequest bool
	// Security echoes the query's DO bit into a response OPT (RFC 3225 §3:
	// the responder must copy the DO state) — ignored on the IsRequest
	// path, which always sets DO.
	DNSSECOK bool
	// ClientWantsPadding, parsed via HasPaddingOption, lets the client opt
	// out via +nopadding / +noalignment.
	ClientWantsPadding bool
	// TCPKeepalive, in 100 ms units (RFC 7828), is only included in
	// TCP-server responses; zero omits it.
	TCPKeepalive uint16
	// NSID attaches this server's identifier option (RFC 5001 §2.2) —
	// the caller gates it on the query having carried NSID (QueryNSID):
	// a name server MUST NOT send NSID to a resolver which did not
	// request it.
	NSID bool
}

// Handler manages EDNS(0) options for outgoing DNS queries and response
// parsing.
type Handler struct {
	defaultECSIPv4   atomic.Pointer[ECSOption]
	defaultECSIPv6   atomic.Pointer[ECSOption]
	defaultECSConfig config.ECSConfig
	detector         *ipdetect.Detector
	CookieGenerator  *CookieGenerator
}

// optionWriter is one EDNS option's serializer: appends the option RR to
// msg.Pseudo when the message role and options call for it, and reports
// whether it wrote (the ApplyToMessage debug line per-option presence).
// Table order is the wire order; a new EDNS option appends one entry here
// (plus its MessageOptions field and the parse side in handler/middleware).
type optionWriter struct {
	name  string
	write func(msg *dns.Msg, opt *MessageOptions) bool
}

// optionWriters is the serialization registry — wire order.
var optionWriters = []optionWriter{
	{"ecs", writeECS},
	{"cookie", func(msg *dns.Msg, opt *MessageOptions) bool {
		if opt.Cookie == "" {
			return false
		}
		msg.Pseudo = append(msg.Pseudo, &dns.COOKIE{Cookie: opt.Cookie})
		return true
	}},
	{"ede", func(msg *dns.Msg, opt *MessageOptions) bool {
		if opt.EDE == nil {
			return false
		}
		msg.Pseudo = append(msg.Pseudo, &dns.EDE{
			InfoCode:  opt.EDE.InfoCode,
			ExtraText: opt.EDE.ExtraText,
		})
		return true
	}},
	{"tcp-keepalive", func(msg *dns.Msg, opt *MessageOptions) bool {
		if opt.IsRequest || opt.TCPKeepalive <= 0 {
			return false
		}
		msg.Pseudo = append(msg.Pseudo, &dns.TCPKEEPALIVE{
			Timeout: opt.TCPKeepalive,
		})
		return true
	}},
	{"nsid", func(msg *dns.Msg, opt *MessageOptions) bool {
		if !opt.NSID {
			return false
		}
		// RFC 5001 §2.3: the response NSID payload is opaque bytes — the
		// fork's NSID struct holds it hex-encoded (packed two digits per
		// octet).
		msg.Pseudo = append(msg.Pseudo, &dns.NSID{Nsid: hex.EncodeToString([]byte(ServerNSID()))})
		return true
	}},
}

// NewHandler creates a Handler with the given default ECS configuration.
func NewHandler(defaultECS config.ECSConfig) (*Handler, error) {
	// RFC 5001: resolve the NSID identifier once at handler init (the OS
	// hostname; ServerNSID's sync.Once keeps later calls free).
	ServerNSID()
	cg, err := NewCookieGenerator()
	if err != nil {
		return nil, err
	}
	h := &Handler{
		defaultECSConfig: defaultECS,
		detector: &ipdetect.Detector{
			TraceURL: defaultECS.AutoDetectURL,
		},
		CookieGenerator: cg,
	}
	// Publish the cache scope before the defaults are parsed — a bare-IP
	// default derives its prefix from it, and the cache keys on the same
	// value for the process lifetime.
	config.SetECSScope(defaultECS)

	if !defaultECS.IsEmpty() {
		if defaultECS.IPv4 != "" {
			if config.IsAutoECSValue(defaultECS.IPv4) {
				log.Infof("EDNS: default ECS IPv4 set to auto; refresh will run in background")
			} else {
				ecs, err := h.parseECSConfig(defaultECS.IPv4, false)
				if err != nil {
					return nil, fmt.Errorf("parse ecs.ipv4: %w", err)
				}
				if ecs != nil {
					h.defaultECSIPv4.Store(ecs)
					log.Infof("EDNS: default ECS IPv4: %s/%d", ecs.Address, ecs.SourcePrefix)
				}
			}
		}
		if defaultECS.IPv6 != "" {
			if config.IsAutoECSValue(defaultECS.IPv6) {
				log.Infof("EDNS: default ECS IPv6 set to auto; refresh will run in background")
			} else {
				ecs, err := h.parseECSConfig(defaultECS.IPv6, true)
				if err != nil {
					return nil, fmt.Errorf("parse ecs.ipv6: %w", err)
				}
				if ecs != nil {
					h.defaultECSIPv6.Store(ecs)
					log.Infof("EDNS: default ECS IPv6: %s/%d", ecs.Address, ecs.SourcePrefix)
				}
			}
		}
	}

	return h, nil
}

// writeECS serializes the ECS option: invalid addresses skip (RFC 7871 §6),
// response scope echoes the authoritative's clamped to the family width
// (§7.3.2), request source prefixes clamp to the maximum cacheable prefix
// (§7.1.1).
func writeECS(msg *dns.Msg, opt *MessageOptions) bool {
	ecs := opt.ECS
	if ecs == nil {
		return false
	}
	if opt.IsRequest {
		// RFC 7871 §7.1.1: the outgoing SOURCE PREFIX-LENGTH is the shorter
		// of the client's and the maximum the resolver caches; the ADDRESS is
		// truncated to match.  The caller's option is untouched — the clamped
		// copy is what gets serialized, and nil (a /0 option, §7.1.2) means
		// no option at all.
		if ecs = OutboundECS(ecs); ecs == nil {
			return false
		}
	}
	if addr := addrToNetip(ecs.Address); !addr.IsValid() {
		// RFC 7871 §6: never serialize an option whose SOURCE PREFIX-LENGTH claims
		// address bytes that are not present.
		if log.IsDebug() {
			log.Debugf("EDNS: skipping ECS option with invalid address")
		}
		return false
	}
	sourcePrefix := ecs.SourcePrefix
	address := addrToNetip(ecs.Address)
	// RFC 7871 §6: a query's SCOPE PREFIX-LENGTH is 0.  §7.3.2: a
	// response echoes the authoritative's scope — the caller sets
	// ecs.ScopePrefix to it (upstream echo / cached entry) — masked
	// here to the family's bit width so the scope never claims bits
	// beyond the serialized address.
	scope := uint8(DefaultECSScope)
	if !opt.IsRequest {
		scopeBits := uint8(128)
		if address.Is4() || address.Is4In6() {
			scopeBits = 32
		}
		scope = min(ecs.ScopePrefix, scopeBits)
	}
	msg.Pseudo = append(msg.Pseudo, &dns.SUBNET{
		Family:  ecs.Family,
		Netmask: sourcePrefix,
		Scope:   scope,
		Address: address,
	})
	return true
}

// ApplyToMessage adds the EDNS(0) options described by opt (ECS, Cookie,
// EDE, Padding, TCP Keepalive, NSID) to a DNS message: header flags first,
// then the option-writer registry in wire order, then padding (the
// cross-cutting option — it must see the final option set to place its
// padding RR last).
func (h *Handler) ApplyToMessage(msg *dns.Msg, opt MessageOptions) {
	if msg == nil {
		return
	}
	// Set EDNS flags directly on the message header (v2 API).
	// UDPSize = 1232 follows DNS Flag Day 2020 recommendation: all modern
	// DNS servers and clients MUST support EDNS with at least 1232 bytes.
	// Per RFC 6891 §6.2.5, the responder's UDPSize reflects its own maximum
	// payload size; the transport layer (UDP datagram size) enforces the
	// minimum of the two endpoints.
	// RFC 9250 §4.6: UDPSize is ignored by DoQ — harmless to set for all transports.
	msg.UDPSize = pool.UDPBufferSize
	// RFC 3225 §3 / RFC 6891 §6.1.3: the response DO bit must mirror the
	// query's DO bit — a responder must not set DO when the query had it
	// clear (responses are built with IsRequest unset here).
	if opt.IsRequest {
		msg.Security = true
		// RFC 9824 §3: the CO (Compact Answers OK) bit asks authoritative
		// servers to return compact denial-of-existence (NODATA + NXNAME
		// signal) instead of NXDOMAIN — smaller responses, no zone
		// enumeration.  §5.1 restoration is handled by the resolver.
		msg.CompactAnswers = true
	} else if opt.DNSSECOK {
		// RFC 3225 §3: the response DO bit mirrors the query's DO bit.
		// Pre-packed cache wire never carries it (the cache packs a
		// synthetic query), so the echo is applied at re-pack time.
		msg.Security = true
	}

	// The Debug log below reads two writers' outcomes; the rest need no
	// tracking — a per-response map here allocated on the EDNS finalize
	// path for log-only data.
	var wroteECS, wroteNSID bool
	dbg := log.IsDebug()
	for i := range optionWriters {
		ok := optionWriters[i].write(msg, &opt)
		if dbg {
			switch optionWriters[i].name {
			case "ecs":
				wroteECS = ok
			case "nsid":
				wroteNSID = ok
			}
		}
	}

	paddingBlockSize := config.DefaultPaddingResponseBlockSize
	if opt.IsRequest {
		paddingBlockSize = config.DefaultPaddingRequestBlockSize
	}
	paddingBytes := addPadding(msg, opt.IsSecure, paddingBlockSize, opt.ClientWantsPadding)

	if log.IsDebug() {
		log.Debugf("EDNS: built OPT secure=%t ecs=%t cookie=%t ede=%t keepalive=%d nsid=%t padding=%d bytes block=%d req=%t want_pad=%t",
			opt.IsSecure, wroteECS, opt.Cookie != "", opt.EDE != nil, opt.TCPKeepalive, wroteNSID, paddingBytes, paddingBlockSize, opt.IsRequest, opt.ClientWantsPadding)
	}
}

// OutboundECS returns the ECS option as it is serialized onto an outbound
// query: the SOURCE PREFIX-LENGTH is clamped to the family's maximum
// cacheable prefix (RFC 7871 §7.1.1; config.ECSScope) and the ADDRESS is
// truncated to match (§6: never serialize bits beyond the prefix).  A /0
// option yields nil: the client asked to hide its address and the resolver
// MUST NOT add it (§7.1.2), so no option goes out and the answer takes the
// family-independent no-ECS cache key.  Nil also when ecs is nil or its
// address cannot be represented — the same conditions under which
// ApplyToMessage would omit the option.  Response-echo and
// response-verification callers use this copy: RFC 7871 §7.3's echo
// verification compares against the query WE sent, not the client's wider
// original.
func OutboundECS(ecs *ECSOption) *ECSOption {
	if ecs == nil || ecs.SourcePrefix == 0 {
		return nil
	}
	address := addrToNetip(ecs.Address)
	if !address.IsValid() {
		return nil
	}
	v4Cap, v6Cap := config.ECSScope()
	prefixCap := v6Cap
	if address.Is4() || address.Is4In6() {
		prefixCap = v4Cap
	}
	sourcePrefix := ecs.SourcePrefix
	if sourcePrefix > prefixCap {
		sourcePrefix = prefixCap
		address = netip.PrefixFrom(address, int(prefixCap)).Masked().Addr()
	}
	return &ECSOption{
		Family:       ecs.Family,
		SourcePrefix: sourcePrefix,
		ScopePrefix:  ecs.ScopePrefix,
		Address:      netipToIP(address),
	}
}

// addrToNetip converts a net.IP to netip.Addr for v2 dns.SUBNET.Address.
func addrToNetip(ip net.IP) netip.Addr {
	if ip == nil {
		return netip.Addr{}
	}
	if ip4 := ip.To4(); ip4 != nil {
		addr, ok := netip.AddrFromSlice(ip4)
		if !ok {
			return netip.Addr{}
		}
		return addr
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}
	}
	return addr
}

// GenerateServerCookie delegates to CookieGenerator.
func (h *Handler) GenerateServerCookie(clientIP net.IP, clientCookie []byte) []byte {
	return h.CookieGenerator.GenerateServerCookie(clientIP, clientCookie)
}

// IsServerCookieValid delegates to CookieGenerator.
func (h *Handler) IsServerCookieValid(clientIP net.IP, clientCookie, serverCookie []byte) CookieValStatus {
	return h.CookieGenerator.IsServerCookieValid(clientIP, clientCookie, serverCookie)
}

// netipToIP converts a netip.Addr back to net.IP for ECSOption compatibility.
func netipToIP(addr netip.Addr) net.IP {
	if !addr.IsValid() {
		return nil
	}
	return net.IP(addr.AsSlice())
}

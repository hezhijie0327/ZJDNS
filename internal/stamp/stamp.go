// Package stamp implements DNSStamp (sdns://) parsing for all major DNS
// protocols as defined by the DNSCrypt project's DNSStamp specification.
//
// Supported protocol IDs:
//
//	0x00 — Plain DNS (Do53)
//	0x01 — DNSCrypt v2
//	0x02 — DNS-over-HTTPS (DoH)
//	0x03 — DNS-over-TLS (DoT)
//	0x04 — DNS-over-QUIC (DoQ)
//	0x05 — Oblivious DoH Target
//	0x81 — DNSCrypt Relay
//	0x85 — Oblivious DoH Relay
//
// The package is foundation-level: zero zjdns imports, standard library only.
package stamp

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProtoType identifies the DNS protocol encoded in a stamp.
type ProtoType uint8

// ServerInformalProperties is a bitmask of informal server properties
// (DNSSEC, NoLog, NoFilter) encoded as a uint64 in the stamp.
type ServerInformalProperties uint64

// DNSStamp holds the decoded fields of an sdns:// stamp, following the
// go-dnsstamps reference implementation.
type DNSStamp struct {
	Proto        ProtoType                // Protocol identifier
	Address      string                   // Server address as host:port
	ProviderName string                   // TLS SNI (DoT/DoQ/DoH), DNSCrypt provider name, or ODoH target host
	Props        ServerInformalProperties // Bitmask of PropDNSSEC | PropNoLog | PropNoFilter
	PublicKey    []byte                   // DNSCrypt Ed25519 server public key (32 bytes)
	Hashes       [][]byte                 // TLS cert hashes for pinning (DoT/DoQ/DoH, VLP-encoded)
	Path         string                   // HTTP path for DoH and ODoH (e.g. "/dns-query")
	BootstrapIPs []string                 // Optional bootstrap IP addresses (VLP-encoded)
}

// Protocol identifiers from the DNS DNSStamp specification.
const (
	ProtoPlain         = ProtoType(0x00)
	ProtoDNSCrypt      = ProtoType(0x01)
	ProtoDOH           = ProtoType(0x02)
	ProtoDOT           = ProtoType(0x03)
	ProtoDOQ           = ProtoType(0x04)
	ProtoODoHTarget    = ProtoType(0x05)
	ProtoDNSCryptRelay = ProtoType(0x81)
	ProtoODoHRelay     = ProtoType(0x85)
)

// Property bitmask flags.
const (
	PropDNSSEC   = ServerInformalProperties(1) << 0
	PropNoLog    = ServerInformalProperties(1) << 1
	PropNoFilter = ServerInformalProperties(1) << 2
)

// DNSStamp prefix used in all sdns:// URIs.
const stampPrefix = "sdns://"

// Default ports for protocols that omit the port in stamps.
// These match config.DefaultHTTPSPort / DefaultTLSPort / DefaultUDPPort
// but are integer-typed for binary stamp parsing (internal/ cannot import config/).
const (
	DefaultHTTPSPort = 443
	DefaultTLSPort   = 853
	DefaultDNSPort   = 53
)

// Minimum wire lengths per protocol: format layout arithmetic
// (proto + props + length prefix + minimum field size), kept named so the
// guards cannot silently desync from the parsers.
const (
	minPlainLen      = 1 + 8 + 1 + 1 // proto + props + addrLen(1) + minAddr(1)
	minDNSCryptLen   = 44            // proto+props+addrLen+addr+pkLen+pk(32)+provLen+prov
	minDoHLen        = 15            // proto + props + addrLen + minAddr + pathLen + minPath
	minDoTDoQLen     = 13            // proto + props + addrLen + minAddr + hashesLen
	minODoHTargetLen = 12            // proto + props + addrLen + minAddr + hashesLen
	minRelayLen      = 2             // proto + LP length byte(1)
)

// DNS name limits (RFC 1035 §2.3.4): presentation-form name ≤ 253 octets,
// each label 1-63 octets.  Enforced on the DNSCrypt provider name
// (draft-denis-dns-stamps §4.2.3).
const (
	maxDNSNameLen  = 253
	maxDNSLabelLen = 63
)

// Common errors returned by Parse.
var (
	ErrNotAStamp        = errors.New("not a stamp: must start with sdns://")
	ErrBase64Decode     = errors.New("stamp base64 decode failed")
	ErrTooShort         = errors.New("stamp too short")
	ErrUnknownProtocol  = errors.New("unknown stamp protocol")
	ErrTruncatedAddress = errors.New("stamp: truncated address")
	ErrTruncatedLength  = errors.New("stamp: truncated length field")
	ErrTruncatedPayload = errors.New("stamp: truncated payload")
	ErrInvalidPort      = errors.New("stamp: invalid port")
	ErrInvalidIP        = errors.New("stamp: invalid IP address")
	ErrTrailingGarbage  = errors.New("stamp: garbage after end")
)

// Parse decodes an sdns:// stamp. The payload layout depends on the protocol:
// plain DNS is proto(1) ‖ props(8) ‖ LP(addr); DNSCrypt adds LP(pk) and
// LP(provider); secure transports add a VLP hash list and (for DoH/ODoH) a
// path; relays are proto(1) ‖ LP(addr).
func Parse(stampStr string) (*DNSStamp, error) {
	if !strings.HasPrefix(stampStr, stampPrefix) {
		return nil, ErrNotAStamp
	}

	bin, err := base64.RawURLEncoding.Strict().DecodeString(stampStr[len(stampPrefix):])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBase64Decode, err)
	}

	if len(bin) < 1 {
		return nil, ErrTooShort
	}

	proto := ProtoType(bin[0])
	var s *DNSStamp

	switch proto {
	case ProtoPlain:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minPlainLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parsePlainDNS(bin); err != nil {
			return nil, err
		}
	case ProtoDNSCrypt:
		s = &DNSStamp{Proto: proto}
		// proto(1) + props(8) + addrLen(1) + addr(1) + pkLen(1) + pk(32) +
		// provLen(1) + prov(1) — 44 is the format minimum; per-field
		// validation below rejects anything structurally invalid.
		if len(bin) < minDNSCryptLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseDNSCrypt(bin); err != nil {
			return nil, err
		}
	case ProtoDOH:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minDoHLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseSecure(bin, "DoH", true, false); err != nil {
			return nil, err
		}
	case ProtoDOT:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minDoTDoQLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseSecure(bin, "DoT", false, false); err != nil {
			return nil, err
		}
	case ProtoDOQ:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minDoTDoQLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseSecure(bin, "DoQ", false, false); err != nil {
			return nil, err
		}
	case ProtoODoHTarget:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minODoHTargetLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseSecure(bin, "ODoH target", true, true); err != nil {
			return nil, err
		}
		// The stamp has no address: the provider name (host or host:port)
		// is what the target URL is built from.
		if s.ProviderName == "" {
			return nil, errors.New("stamp: ODoH target has no host name")
		}
		if _, err := stripAndValidatePort(s.ProviderName); err != nil {
			return nil, err
		}
	case ProtoDNSCryptRelay:
		s = &DNSStamp{Proto: proto}
		// proto(1) + LP length byte(1) — the structural minimum; the LP
		// payload bounds are validated by parseDNSCryptRelay.
		if len(bin) < minRelayLen {
			return nil, ErrTooShort
		}
		if err := s.parseDNSCryptRelay(bin); err != nil {
			return nil, err
		}
	case ProtoODoHRelay:
		s = &DNSStamp{Proto: proto}
		if len(bin) < minDoTDoQLen {
			return nil, ErrTooShort
		}
		s.Props = ServerInformalProperties(binary.LittleEndian.Uint64(bin[1:9]))
		if err := s.parseSecure(bin, "ODoH relay", true, false); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnknownProtocol, proto)
	}

	return s, nil
}

// ParseRelayTarget decodes the relay form of a stamp, "sdns://<relay>/<target>":
// a relay stamp and the service stamp reached through it — an ODoH relay
// ahead of an ODoH target.  relay is nil for a plain stamp.
func ParseRelayTarget(stampStr string) (relay, target *DNSStamp, err error) {
	if !strings.HasPrefix(stampStr, stampPrefix) {
		return nil, nil, ErrNotAStamp
	}
	encodedRelay, encodedTarget, hasRelay := strings.Cut(stampStr[len(stampPrefix):], "/")
	if !hasRelay {
		target, err = Parse(stampStr)
		return nil, target, err
	}
	if relay, err = Parse(stampPrefix + encodedRelay); err != nil {
		return nil, nil, fmt.Errorf("relay stamp: %w", err)
	}
	if target, err = Parse(stampPrefix + encodedTarget); err != nil {
		return nil, nil, fmt.Errorf("target stamp: %w", err)
	}
	return relay, target, nil
}

// ProtoToConfig maps a stamp protocol ID to the corresponding config protocol
// string ("dnscrypt-relay" / "odoh-relay" / "odoh" for the relay and ODoH
// target types).
//
// The encrypted-protocol stamps map to the config/upstream protocol
// vocabulary, NOT the stamp's own names: the upstream client dispatches DoT
// via ExecuteTLS under ProtoTLS ("tls"), DoQ via ExecuteQUIC under ProtoQUIC
// ("quic"), DoH via ExecuteHTTPS under ProtoHTTPS ("https").  Returning the
// stamp names ("dot"/"doq"/"doh") would be silently broken: validateConfig
// runs before stamp normalization, so the invalid protocol bypasses
// validation and every query fails with "unsupported protocol".
func ProtoToConfig(stampProto ProtoType) string {
	switch stampProto {
	case ProtoPlain:
		return "udp"
	case ProtoDNSCrypt:
		return "dnscrypt"
	case ProtoDOH:
		return "https"
	case ProtoDOT:
		return "tls"
	case ProtoDOQ:
		return "quic"
	case ProtoODoHTarget:
		return "odoh"
	case ProtoDNSCryptRelay:
		return "dnscrypt-relay"
	case ProtoODoHRelay:
		return "odoh-relay"
	default:
		return ""
	}
}

// BuildDoHURL constructs the full https:// URL from the stamp's DoH fields.
// Address supplies host:port; ProviderName optionally overrides the host;
// Path provides the HTTP endpoint (defaults to /dns-query).
func (s *DNSStamp) BuildDoHURL() string {
	host, port, err := net.SplitHostPort(s.Address)
	if err != nil {
		// No port present: use the whole address as the host (a bare IPv6
		// literal gets bracketed by JoinHostPort) and default to 443.
		host = s.Address
		port = strconv.Itoa(DefaultHTTPSPort)
	}
	if s.ProviderName != "" {
		// The provider name is the TLS SNI host — it must be the URL host,
		// not the address.  The encoder moves the port onto the hostname
		// ("host:port"), so a port-bearing provider name supplies the URL
		// port — otherwise JoinHostPort brackets the whole thing into an
		// invalid "[host:port]:port" URL.  The cheap colon check
		// keeps the common hostname-only path allocation- and error-free.
		if strings.Contains(s.ProviderName, ":") {
			if hn, hp, err := net.SplitHostPort(s.ProviderName); err == nil {
				host = hn
				port = hp
			} else {
				host = s.ProviderName
			}
		} else {
			host = s.ProviderName
		}
	} else {
		// SplitHostPort already stripped brackets; a bare IPv6 fallback
		// still carries them — strip before JoinHostPort re-brackets.
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	path := s.Path
	if path == "" {
		path = "/dns-query"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + net.JoinHostPort(host, port) + path
}

// Hostname is the provider name without its port — the name a certificate is
// issued for.  Stamps carry a non-default port on the provider name
// ("host:port"), which is not part of the identity a TLS client verifies.
func (s *DNSStamp) Hostname() string {
	host, _ := stripAndValidatePort(s.ProviderName)
	return host
}

// BuildODoHURL constructs the target URL from an ODoH target stamp: the
// provider name (host or host:port) and the HTTP path (default /dns-query).
func (s *DNSStamp) BuildODoHURL() string {
	path := s.Path
	if path == "" {
		path = "/dns-query"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + s.ProviderName + path
}

// BuildODoHRelayTemplate constructs the relay URI template an ODoH client
// posts to — "https://relay.example/proxy{?targethost,targetpath}" (RFC 9230
// §4.1) — from an ODoH relay stamp.  The provider name is the URL host; the
// relay address contributes its port unless it is the default 443.
func (s *DNSStamp) BuildODoHRelayTemplate() string {
	host := s.ProviderName
	if host == "" {
		host = s.Address
	}
	if _, port, err := net.SplitHostPort(s.Address); err == nil && !strings.Contains(host, ":") && port != strconv.Itoa(DefaultHTTPSPort) {
		host = net.JoinHostPort(host, port)
	}
	path := s.Path
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + host + path + "{?targethost,targetpath}"
}

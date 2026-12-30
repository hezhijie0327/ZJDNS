// Package stamp implements DNSStamp (sdns://) parsing for all major DNS
// protocols as defined by the DNSCrypt project's DNSStamp specification.
package stamp

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// readVLP reads a Variable Length Prefixed sequence from bin at pos.
// The high bit (0x80) of each length byte indicates another element follows.
// Returns the decoded byte slices, the new position, and any error.
func readVLP(bin []byte, pos, binLen int) (elements [][]byte, newPos int, err error) {
	for {
		if pos >= binLen {
			return nil, pos, ErrTruncatedLength
		}
		vlen := int(bin[pos])
		length := vlen & ^0x80 // clear continuation bit
		if 1+length > binLen-pos {
			return nil, pos, ErrTruncatedPayload
		}
		pos++
		if length > 0 {
			elem := make([]byte, length)
			copy(elem, bin[pos:pos+length])
			elements = append(elements, elem)
		}
		pos += length
		if vlen&0x80 != 0x80 {
			break
		}
	}
	return elements, pos, nil
}

// normaliseStampAddr validates the host:port shape of a parsed stamp address
// and appends defPort when the port is missing (requirePort=false) or
// rejects a missing port (requirePort=true, relay stamps).  Shared by the
// plain, DNSCrypt and relay parsers — the bound operator must not diverge
// between them.  The address is stored in its canonical form: the port in
// decimal without leading zeros, an IPv6 literal bracketed.
func (s *DNSStamp) normaliseStampAddr(label string, defPort int, requirePort bool) error {
	// An IPv6 literal is bracketed (draft-denis-dns-stamps §4.1).  Colons
	// outside brackets never name an address: splitting "::1:53" at the last
	// colon would read it as the address ::1 — a different host than the
	// literal names.
	if !strings.HasPrefix(s.Address, "[") && strings.Count(s.Address, ":") > 1 {
		return fmt.Errorf("%s address must be an IP address — bracket an IPv6 literal", label)
	}
	host := s.Address
	var port string
	// The last ":" splits host from port unless it sits inside "[…]" — a
	// bracketed literal without a port carries no separator.
	if colIndex := strings.LastIndex(s.Address, ":"); colIndex > strings.LastIndex(s.Address, "]") {
		host, port = s.Address[:colIndex], s.Address[colIndex+1:]
	} else if requirePort {
		return fmt.Errorf("%s address must include a port", label)
	} else {
		port = strconv.Itoa(defPort)
	}
	if port == "" {
		return errors.New("stamp: empty port")
	}
	p, err := parsePort(port)
	if err != nil {
		return err
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if net.ParseIP(host) == nil {
		return fmt.Errorf("%s address must be an IP address", label)
	}
	s.Address = net.JoinHostPort(host, strconv.Itoa(p))
	return nil
}

func (s *DNSStamp) parsePlainDNS(bin []byte) error {
	binLen := len(bin)
	pos := 9 // skip proto(1) + props(8)

	if pos >= binLen {
		return ErrTruncatedLength
	}
	length := int(bin[pos])
	if 1+length > binLen-pos {
		return errors.New("stamp: invalid plain DNS stamp")
	}
	pos++
	s.Address = string(bin[pos : pos+length])
	pos += length

	if err := s.normaliseStampAddr("plain DNS", DefaultDNSPort, false); err != nil {
		return err
	}
	if pos != binLen {
		return ErrTrailingGarbage
	}
	return nil
}

// parseDNSCrypt parses a DNSCrypt stamp payload (protocol 0x01).
// Format: [addr_len:1][addr][pk_len:1][pk][prov_len:1][prov]
func (s *DNSStamp) parseDNSCrypt(bin []byte) error {
	binLen := len(bin)
	pos := 9 // skip proto(1) + props(8)

	// Address.
	if pos >= binLen {
		return ErrTruncatedLength
	}
	length := int(bin[pos])
	// Uses >= (vs > for plain DNS) because DNSCrypt addresses may be
	// zero-length in relay mode, but validation still requires at least
	// one byte beyond the length octet to distinguish a present-but-empty
	// address from a truncated stamp.  When binLen-pos == 1 the stamp is
	// truncated — there aren't enough bytes for a valid DNSCrypt record.
	if 1+length >= binLen-pos {
		return errors.New("stamp: invalid DNSCrypt stamp")
	}
	pos++
	s.Address = string(bin[pos : pos+length])
	pos += length

	if err := s.normaliseStampAddr("DNSCrypt", DefaultHTTPSPort, false); err != nil {
		return err
	}

	// Public key — MUST be exactly 32 bytes per §4.2.3.
	if pos >= binLen {
		return ErrTruncatedLength
	}
	length = int(bin[pos])
	if length != 32 {
		return errors.New("stamp: DNSCrypt public key must be exactly 32 bytes")
	}
	if 1+length >= binLen-pos {
		return errors.New("stamp: invalid DNSCrypt stamp")
	}
	pos++
	s.PublicKey = make([]byte, length)
	copy(s.PublicKey, bin[pos:pos+length])
	pos += length

	// Provider name — MUST be a valid DNS name without a terminating period per §4.2.3.
	if pos >= binLen {
		return ErrTruncatedLength
	}
	length = int(bin[pos])
	if length >= binLen-pos {
		return errors.New("stamp: invalid DNSCrypt stamp")
	}
	pos++
	s.ProviderName = string(bin[pos : pos+length])
	pos += length

	if err := s.normaliseProviderName(); err != nil {
		return err
	}
	if err := validateDNSName(s.ProviderName); err != nil {
		return err
	}

	if pos != binLen {
		return ErrTrailingGarbage
	}
	return nil
}

// parseSecure parses a secure-transport stamp payload.
// skipAddr omits address/hash parsing (ODoH Target has no address field).
func (s *DNSStamp) parseSecure(bin []byte, name string, hasPath, skipAddr bool) error {
	binLen := len(bin)
	pos := 9

	if !skipAddr {
		length := int(bin[pos])
		if 1+length >= binLen-pos {
			return fmt.Errorf("invalid %s stamp", name)
		}
		pos++
		s.Address = string(bin[pos : pos+length])
		pos += length

		hashes, newPos, err := readVLP(bin, pos, binLen)
		if err != nil {
			return fmt.Errorf("%s cert hashes: %w", name, err)
		}
		for _, h := range hashes {
			if len(h) != 32 {
				return fmt.Errorf("%s certificate hash must be 32 bytes", name)
			}
		}
		s.Hashes = hashes
		pos = newPos
	}

	if pos >= binLen {
		return ErrTruncatedLength
	}
	length := int(bin[pos])
	if 1+length > binLen-pos {
		return fmt.Errorf("invalid %s stamp", name)
	}
	pos++
	s.ProviderName = string(bin[pos : pos+length])
	pos += length
	if err := s.normaliseProviderName(); err != nil {
		return err
	}

	if hasPath {
		if pos >= binLen {
			return ErrTruncatedLength
		}
		length = int(bin[pos])
		if 1+length > binLen-pos {
			return fmt.Errorf("invalid %s stamp", name)
		}
		pos++
		s.Path = string(bin[pos : pos+length])
		pos += length
		// §4.3.3/§5.3.2: the path MUST start with "/" — accepting a bare
		// segment would let BuildDoHURL silently prefix it into a "working"
		// URL, converting the MUST into a guess.
		if s.Path != "" && !strings.HasPrefix(s.Path, "/") {
			return fmt.Errorf("%s path: %w", name, ErrInvalidPath)
		}
	}

	if !skipAddr && pos < binLen {
		bootstrapIPs, bpPos, bpErr := readVLP(bin, pos, binLen)
		if bpErr != nil {
			return fmt.Errorf("%s bootstrap IPs: %w", name, bpErr)
		}
		for _, ip := range bootstrapIPs {
			// §4.3.3: bootstrap addresses follow the addr format — stored in
			// the same canonical form as the addr field itself.
			canonical, err := canonicalIPField(string(ip))
			if err != nil {
				return fmt.Errorf("%s bootstrap IPs: %w", name, err)
			}
			s.BootstrapIPs = append(s.BootstrapIPs, canonical)
		}
		pos = bpPos
	}

	if pos != binLen {
		return ErrTrailingGarbage
	}

	if !skipAddr {
		// The address may be empty only when the name can be resolved
		// (§4.3.2) — a stamp naming neither dials nothing.
		if s.Address != "" {
			canonical, err := canonicalIPField(s.Address)
			if err != nil {
				return err
			}
			s.Address = canonical
		} else if s.ProviderName == "" {
			return fmt.Errorf("%s stamp has no address or host name", name)
		}
	}
	return nil
}

func (s *DNSStamp) parseDNSCryptRelay(bin []byte) error {
	binLen := len(bin)
	pos := 1 // relay stamps have no properties — skip only proto byte

	if pos >= binLen {
		return ErrTruncatedLength
	}
	length := int(bin[pos])
	if 1+length > binLen-pos {
		return errors.New("stamp: invalid DNSCrypt relay stamp")
	}
	pos++
	s.Address = string(bin[pos : pos+length])
	pos += length

	if err := s.normaliseStampAddr("DNSCrypt relay", 0, true); err != nil {
		return err
	}
	if pos != binLen {
		return ErrTrailingGarbage
	}
	return nil
}

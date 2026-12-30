package stamp

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// MarshalStamp encodes the stamp back to an sdns:// URI, reporting an error
// instead of emitting a sentinel string.  Use this in error-capable paths
// (CLI); String() keeps the sentinel for the fmt.Stringer constraint.
func (s *DNSStamp) MarshalStamp() (string, error) {
	// Length guards: wire fields are single-byte length-prefixed and VLP
	// elements cap at 127 bytes — the previous byte(len(x)) truncation
	// silently produced stamps that decode to garbage. Fail instead of
	// emitting corrupted output.
	if len(s.Address) > 255 || len(s.ProviderName) > 255 || len(s.Path) > 255 || len(s.PublicKey) > 255 {
		return "", errors.New("stamp field exceeds 255-byte single-byte length prefix")
	}
	for _, h := range s.Hashes {
		if len(h) > 127 {
			return "", errors.New("stamp hash exceeds 127-byte VLP limit")
		}
	}
	for _, b := range s.BootstrapIPs {
		if len(b) > 127 {
			return "", errors.New("stamp bootstrap IP exceeds 127-byte VLP limit")
		}
	}
	switch s.Proto {
	case ProtoPlain:
		return s.plainString(), nil
	case ProtoDNSCrypt:
		// §4.2.3: the provider name must be a valid DNS name — fail fast
		// at stamp generation instead of emitting an unusable stamp.  It is
		// queried as a DNS name, so an IDN is stored in A-label form.
		ascii, err := asciiHostname(s.ProviderName)
		if err != nil {
			return "", err
		}
		if err := validateDNSName(ascii); err != nil {
			return "", err
		}
		return s.dnsCryptString(ascii), nil
	case ProtoDOH:
		return s.encodeSecure(ProtoDOH, DefaultHTTPSPort, false)
	case ProtoDOT:
		return s.encodeSecure(ProtoDOT, DefaultTLSPort, true)
	case ProtoDOQ:
		return s.encodeSecure(ProtoDOQ, DefaultTLSPort, true)
	case ProtoODoHTarget:
		if _, _, err := splitProviderName(s.ProviderName); err != nil {
			return "", err
		}
		return s.oDohTargetString()
	case ProtoDNSCryptRelay:
		return s.dnsCryptRelayString(), nil
	case ProtoODoHRelay:
		return s.encodeSecure(ProtoODoHRelay, DefaultHTTPSPort, false)
	default:
		return "", fmt.Errorf("unknown protocol %d", s.Proto)
	}
}

// String encodes the stamp back to an sdns:// URI.  As a fmt.Stringer it
// cannot return an error — encoding failures surface as "sdns://error:..."
// sentinels; use MarshalStamp for error-capable paths.
func (s *DNSStamp) String() string {
	uri, err := s.MarshalStamp()
	if err != nil {
		return "sdns://error:" + err.Error()
	}
	return uri
}

func newStampHeader(proto uint8, props uint64) []byte {
	bin := make([]byte, 0, 128)
	bin = append(bin, proto)
	var propsBytes [8]uint8
	binary.LittleEndian.PutUint64(propsBytes[:], props)
	bin = append(bin, propsBytes[:]...)
	return bin
}

func (s *DNSStamp) plainString() string {
	bin := newStampHeader(byte(ProtoPlain), uint64(s.Props))
	addr := stripDefaultPort(s.Address, DefaultDNSPort)
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: address length bounded to 255
	bin = append(bin, []byte(addr)...)
	return stampPrefix + base64.RawURLEncoding.EncodeToString(bin)
}

func (s *DNSStamp) dnsCryptString(providerName string) string {
	bin := newStampHeader(byte(ProtoDNSCrypt), uint64(s.Props))
	addr := stripDefaultPort(s.Address, DefaultHTTPSPort)
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: address length bounded to 255
	bin = append(bin, []byte(addr)...)
	bin = append(bin, byte(len(s.PublicKey))) //nolint:gosec // G115: key size is 32
	bin = append(bin, s.PublicKey...)
	bin = append(bin, byte(len(providerName))) //nolint:gosec // G115: name length bounded to 255
	bin = append(bin, []byte(providerName)...)
	return stampPrefix + base64.RawURLEncoding.EncodeToString(bin)
}

func (s *DNSStamp) oDohTargetString() (string, error) {
	// §4.3.3/§5.3.2: a hand-built stamp must not emit a slash-less path —
	// the parser rejects the same shape, so the round trip stays closed.
	if s.Path != "" && !strings.HasPrefix(s.Path, "/") {
		return "", fmt.Errorf("path: %w", ErrInvalidPath)
	}
	bin := newStampHeader(byte(ProtoODoHTarget), uint64(s.Props))
	providerName := stripDefaultPort(s.ProviderName, DefaultHTTPSPort)
	bin = append(bin, byte(len(providerName))) //nolint:gosec // G115: name length bounded to 255
	bin = append(bin, []byte(providerName)...)
	bin = append(bin, byte(len(s.Path))) //nolint:gosec // G115: path length bounded to 255
	bin = append(bin, []byte(s.Path)...)
	return stampPrefix + base64.RawURLEncoding.EncodeToString(bin), nil
}

func (s *DNSStamp) dnsCryptRelayString() string {
	// The port rides verbatim: relay stamps carry a mandatory port
	// (§4.7.2), so stripping the default would produce a stamp the parser
	// rejects.
	bin := append([]byte{byte(ProtoDNSCryptRelay), byte(len(s.Address))}, s.Address...) //nolint:gosec // G115: proto byte, address length bounded to 255
	return stampPrefix + base64.RawURLEncoding.EncodeToString(bin)
}

// encodeSecure encodes a secure-transport stamp with protocol proto and default
// port.  skipPath omits the /dns-query path (used by DoT and DoQ).
func (s *DNSStamp) encodeSecure(proto ProtoType, port int, skipPath bool) (string, error) {
	// §4.3.3/§5.3.2: a hand-built stamp must not emit a slash-less path —
	// the parser rejects the same shape, so the round trip stays closed.
	if !skipPath && s.Path != "" && !strings.HasPrefix(s.Path, "/") {
		return "", fmt.Errorf("path: %w", ErrInvalidPath)
	}
	bin := newStampHeader(byte(proto), uint64(s.Props))
	addr, providerName := encodeAddrAndHostname(s.Address, s.ProviderName, port)
	// The transform above moves the address port onto the provider name and
	// brackets a bare IPv6 literal, so the transformed fields are what the
	// single-byte prefixes must hold — checked here, byte(len(x)) would
	// otherwise truncate and emit a stamp that decodes to garbage.
	if len(addr) > 255 || len(providerName) > 255 {
		return "", errors.New("stamp field exceeds 255-byte single-byte length prefix")
	}
	// The name the stamp carries is spliced into URLs and verified as a TLS
	// identity — a hand-built stamp must not emit a malformed one (§5.3.2).
	if _, _, err := splitProviderName(providerName); err != nil {
		return "", err
	}
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: address length bounded to 255
	bin = append(bin, []byte(addr)...)
	bin = appendHashes(bin, s.Hashes)
	bin = append(bin, byte(len(providerName))) //nolint:gosec // G115: name length bounded to 255
	bin = append(bin, []byte(providerName)...)
	if !skipPath {
		bin = append(bin, byte(len(s.Path))) //nolint:gosec // G115: path length bounded to 255
		bin = append(bin, []byte(s.Path)...)
	}
	bin = appendBootstrapIPs(bin, s.BootstrapIPs)
	return stampPrefix + base64.RawURLEncoding.EncodeToString(bin), nil
}

// stripDefaultPort removes a trailing defaultPort from host:port.  A bare
// IPv6 literal keeps its brackets: draft-denis-dns-stamps §4.1 requires them
// and the decoder rejects an unbracketed literal.
func stripDefaultPort(s string, defaultPort int) string {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return s // no port present
	}
	if p, err := strconv.Atoi(port); err == nil && p == defaultPort {
		return bracketIPv6(host)
	}
	return s
}

// bracketIPv6 wraps a bare IPv6 literal in square brackets (RFC 3986 §3.2.2).
// The decoder's splitOptionalPort requires brackets to disambiguate the port.
func bracketIPv6(host string) string {
	if strings.HasPrefix(host, "[") {
		return host // already bracketed
	}
	if strings.Count(host, ":") > 1 {
		return "[" + host + "]"
	}
	return host
}

// encodeAddrAndHostname normalises the address/name pair for a secure stamp:
// the port rides on the provider name (draft-denis-dns-stamps §4.3.2, the
// form public stamp lists carry), moving there from the address when the
// name has none of its own.  A stamp without a provider name keeps the port
// on its address — inventing a name out of the IP would turn into a
// certificate identity on re-encoding.  Either way the port is written in
// decimal without leading zeros, the form the parser stores.
func encodeAddrAndHostname(addr, hostname string, defaultPort int) (encodedAddr, encodedHost string) {
	if host, port := splitOptionalPort(addr); port != "" {
		if p, err := parsePort(port); err == nil {
			port = strconv.Itoa(p)
		}
		addr = net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"), port)
		if hostname != "" {
			addr = bracketIPv6(host)
			if _, hostPort := splitOptionalPort(hostname); hostPort == "" {
				hostname = hostname + ":" + port
			}
		}
	}
	// Bracket bare IPv6 in the no-port case too (a plain IPv6 address
	// without a port still needs brackets for the decoder).
	return bracketIPv6(addr), stripDefaultPort(hostname, defaultPort)
}

func appendHashes(bin []byte, hashes [][]byte) []byte {
	if len(hashes) == 0 {
		return append(bin, 0x00)
	}
	last := len(hashes) - 1
	for i, hash := range hashes {
		vlen := len(hash)
		if i < last {
			vlen |= 0x80
		}
		bin = append(bin, byte(vlen)) //nolint:gosec // G115: VLP length ≤ 127
		bin = append(bin, hash...)
	}
	return bin
}

func appendBootstrapIPs(bin []byte, bootstrapIPs []string) []byte {
	// Optional field (draft-denis-dns-stamps §4.3.1: "LP(path)
	// [ ‖ VLP(bootstrap…) ]"): an empty list omits the whole section.  The
	// ecosystem's stamps carry no terminator byte there, and a stray 0x00
	// broke the encode/decode round trip — a parsed stamp re-encoded to a
	// different, longer string.
	if len(bootstrapIPs) == 0 {
		return bin
	}
	last := len(bootstrapIPs) - 1
	for i, bootstrapIP := range bootstrapIPs {
		vlen := len(bootstrapIP)
		if i < last {
			vlen |= 0x80
		}
		bin = append(bin, byte(vlen)) //nolint:gosec // G115: VLP length ≤ 127
		bin = append(bin, []byte(bootstrapIP)...)
	}
	return bin
}

// parsePort validates a stamp port (draft-denis-dns-stamps §5.3.2: 1-65535)
// and reports its numeric value — the form addresses are stored in, so
// "0443" and "443" do not read as different ports after a re-encoding.
func parsePort(port string) (int, error) {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return 0, ErrInvalidPort
	}
	return int(p), nil
}

// validateDNSName enforces the DNSCrypt stamp provider-name requirements
// (draft-denis-dns-stamps §4.2.3): a valid DNS name in LDH presentation form
// with no terminating period.  Underscores are rejected — provider names are
// hostnames.
func validateDNSName(name string) error {
	if name == "" {
		return errors.New("stamp: provider name must not be empty")
	}
	if strings.HasSuffix(name, ".") {
		return errors.New("stamp: provider name must not include a terminating period")
	}
	if len(name) > maxDNSNameLen {
		return errors.New("stamp: provider name exceeds 253 characters")
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) < 1 || len(label) > maxDNSLabelLen {
			return fmt.Errorf("stamp: provider name label %q must be 1-63 characters", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("stamp: provider name label %q must not start or end with a hyphen", label)
		}
		for _, c := range label {
			if !isLDH(c) {
				return fmt.Errorf("stamp: provider name label %q contains invalid characters", label)
			}
		}
	}
	return nil
}

// isLDH reports whether c is a letter-digit-hyphen character (RFC 1035 §2.3.1).
func isLDH(c rune) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
		return true
	default:
		return false
	}
}

// canonicalIPField checks one stamp IP field — an IPv4 literal or a
// bracketed IPv6 literal, with an optional port (draft-denis-dns-stamps
// §4.1; §4.3.3 makes the bootstrap entries follow the same format) — and
// reports it in canonical form: the port in decimal without leading zeros.
// A field without a port is returned as written.
func canonicalIPField(field string) (string, error) {
	host, port := splitOptionalPort(field)
	p := 0
	if port != "" {
		var err error
		if p, err = parsePort(port); err != nil {
			return "", err
		}
	}
	// An IPv6 literal is written bracketed — colons outside brackets never
	// name an address (splitOptionalPort already took an optional port).
	bracketed := strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]")
	if strings.Count(host, ":") > 0 && !bracketed {
		return "", errors.New("stamp: invalid IP address")
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if net.ParseIP(host) == nil {
		return "", ErrInvalidIP
	}
	if port == "" {
		return field, nil
	}
	return net.JoinHostPort(host, strconv.Itoa(p)), nil
}

// splitProviderName splits a provider name into its host — in A-label form —
// and optional port, rejecting a malformed name (§5.3.2).
func splitProviderName(name string) (host, port string, err error) {
	if _, err = stripAndValidatePort(name); err != nil {
		return "", "", err
	}
	host, port = splitOptionalPort(name)
	host, err = asciiHostname(host)
	return host, port, err
}

// normaliseProviderName validates the stamp's provider name and stores it in
// the form connections use: hostnames in A-labels, with its optional port.
// Deliberate draft deviation — §5.4 wants the Unicode form stored with
// punycode applied only at use; public stamp lists carry A-labels, so the
// payload keeps the wire-vetted form (docs/rfc/guideline.md).
func (s *DNSStamp) normaliseProviderName() error {
	host, port, err := splitProviderName(s.ProviderName)
	if err != nil {
		return err
	}
	s.ProviderName = host
	if port != "" {
		p, err := parsePort(port)
		if err != nil {
			return err
		}
		s.ProviderName = host + ":" + strconv.Itoa(p)
	}
	return nil
}

// asciiHostname validates a stamp hostname and reports it in A-label form.
// The name is spliced into URLs and verified as a TLS identity, so beyond
// "Hostnames MUST be valid DNS names" (§5.3.2) it must be valid UTF-8 and
// carry no control character or URL delimiter.  ASCII names pass through
// untouched — case and spelling are the stamp's.
func asciiHostname(host string) (string, error) {
	// A bracketed literal already has the form a URL host takes.
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") || net.ParseIP(host[1:len(host)-1]) == nil {
			return "", fmt.Errorf("%w: %q", ErrInvalidHostname, host)
		}
		return host, nil
	}
	if !utf8.ValidString(host) || strings.ContainsFunc(host, isHostnameForbidden) {
		return "", fmt.Errorf("%w: %q", ErrInvalidHostname, host)
	}
	if isASCII(host) {
		return host, nil
	}
	name, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %w", ErrInvalidHostname, host, err)
	}
	return name, nil
}

// isHostnameForbidden reports the ASCII a URL host cannot carry: control
// characters, space, and the URL delimiters (a percent sign would be the
// percent-encoding §4.3.3 forbids).
func isHostnameForbidden(c rune) bool {
	return c <= ' ' || c == 0x7f || strings.ContainsRune(`/\?#@%[]`, c)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

func stripAndValidatePort(s string) (string, error) {
	host, port := splitOptionalPort(s)
	if strings.HasSuffix(s, ":") {
		return "", errors.New("stamp: empty port")
	}
	// A DNS name carries no colon (draft-denis-dns-stamps §5.3.2) — only an
	// IPv6 literal does, and only inside its brackets.  An unbracketed one is
	// ambiguous with the host:port separator: splitOptionalPort reads "::1:53"
	// as one bare literal, so a port appended to such a name is lost.
	if !strings.HasPrefix(host, "[") && strings.Contains(host, ":") {
		return "", fmt.Errorf("%w: %q — bracket an IPv6 literal", ErrInvalidHostname, s)
	}
	if port == "" {
		return host, nil
	}
	if _, err := parsePort(port); err != nil {
		return "", errors.New("stamp: port range")
	}
	return host, nil
}

func splitOptionalPort(s string) (host, port string) {
	colIndex := strings.LastIndex(s, ":")
	bracketIndex := strings.LastIndex(s, "]")
	if colIndex < bracketIndex || colIndex < 0 {
		return s, ""
	}
	// A bare IPv6 address has multiple colons and no brackets: do not treat
	// the last colon as a host:port separator (::1 would parse as host ":").
	if bracketIndex < 0 && strings.Count(s, ":") > 1 {
		return s, ""
	}
	host = s[:colIndex]
	// Restore trailing bracket stripped by the colon split for IPv6 addresses.
	if bracketIndex >= 0 && host != "" && host[0] == '[' && host[len(host)-1] != ']' {
		host += "]"
	}
	return host, s[colIndex+1:]
}

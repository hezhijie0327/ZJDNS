package stamp

import (
	"encoding/base64"
	"errors"
	"net"
	"testing"
)

// secureStamp builds a DoH/DoT/DoQ stamp payload from raw fields — the
// parser is under test, so nothing here goes through the encoder's
// normalisation.
func secureStamp(proto ProtoType, addr string, hashes [][]byte, hostname, path string, bootstrap ...string) string {
	bin := newStampHeader(byte(proto), 0)
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: test vector
	bin = append(bin, addr...)
	bin = appendHashes(bin, hashes)
	bin = append(bin, byte(len(hostname))) //nolint:gosec // G115: test vector
	bin = append(bin, hostname...)
	if proto == ProtoDOH {
		bin = append(bin, byte(len(path))) //nolint:gosec // G115: test vector
		bin = append(bin, path...)
	}
	return stampPrefix + base64.RawURLEncoding.EncodeToString(appendBootstrapIPs(bin, bootstrap))
}

// TestParseHostnameRules pins the secure-stamp hostname rule set
// (draft-denis-dns-stamps §5.3.2, §5.4): the name is spliced into URLs and
// verified as a TLS identity, so control characters and URL delimiters are
// rejected, a port is validated, and an IDN lands in A-label form.  ASCII
// names pass through verbatim.
func TestParseHostnameRules(t *testing.T) {
	hash := make([]byte, 32)
	for _, tc := range []struct{ label, hostname, want string }{
		{"plain", "dot.example.com", "dot.example.com"},
		{"case kept", "DNS.Example.COM", "DNS.Example.COM"},
		{"port", "dot.example.com:8533", "dot.example.com:8533"},
		{"ipv6 literal", "[::1]:853", "[::1]:853"},
		{"a-label verbatim", "xn--bcher-kva.example", "xn--bcher-kva.example"},
		{"idn", "bücher.example", "xn--bcher-kva.example"},
		{"non-utf8", "dot\xd3Mexample.com", ""},
		{"control", "dot.example.com\n", ""},
		{"space", "dot example.com", ""},
		{"url path", "dot.example.com/dns-query", ""},
		{"userinfo", "dot.example.com@evil.test", ""},
		{"query", "dot.example.com?x", ""},
		{"fragment", "dot.example.com#x", ""},
		{"percent", "dot%2eexample.com", ""},
		{"unbracketed ipv6", "[::1", ""},
		{"bare ipv6 literal", "::1", ""},
		{"colon in name", "dot.example.com:8533:1", ""},
		{"bracketed non-ip", "[dot.example.com]", ""},
		{"port zero", "dot.example.com:0", ""},
		{"port range", "dot.example.com:65536", ""},
		{"empty port", "dot.example.com:", ""},
	} {
		st, err := Parse(secureStamp(ProtoDOT, "192.0.2.1", [][]byte{hash}, tc.hostname, ""))
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: hostname %q accepted as %q", tc.label, tc.hostname, st.ProviderName)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: hostname %q rejected: %v", tc.label, tc.hostname, err)
			continue
		}
		if st.ProviderName != tc.want {
			t.Errorf("%s: hostname %q stored as %q, want %q", tc.label, tc.hostname, st.ProviderName, tc.want)
		}
		if _, _, err := splitProviderName(tc.hostname); err != nil && tc.want != "" {
			t.Errorf("%s: hostname %q fails the encoder's check: %v", tc.label, tc.hostname, err)
		}
	}
}

// TestParseHostnameRejectsStampWithNoHost covers the one address rule the
// hostname interplays with: the address may be empty only when the stamp
// names a host to resolve (draft-denis-dns-stamps §4.3.2).
func TestParseSecureAddressRules(t *testing.T) {
	hash := make([]byte, 32)

	st, err := Parse(secureStamp(ProtoDOT, "", [][]byte{hash}, "dot.example.com", ""))
	if err != nil {
		t.Fatalf("addressless DoT stamp with a host name rejected: %v", err)
	}
	if got := st.ServerAddr(); got != "dot.example.com:853" {
		t.Errorf("ServerAddr() = %q, want the host name at the default port", got)
	}

	if _, err := Parse(secureStamp(ProtoDOT, "", [][]byte{hash}, "", "")); err == nil {
		t.Error("DoT stamp with neither address nor host name accepted")
	}

	if _, err := Parse(secureStamp(ProtoDOH, "9.9.9.9", nil, "doh.example.com", "/dns-query", "not-an-ip")); !errors.Is(err, ErrInvalidIP) {
		t.Errorf("non-IP bootstrap entry: err = %v, want ErrInvalidIP (§4.3.3)", err)
	}

	st, err = Parse(secureStamp(ProtoDOH, "9.9.9.9", nil, "doh.example.com", "/dns-query", "[2606:4700::1111]", "149.112.112.112"))
	if err != nil {
		t.Fatalf("bracketed IPv6 bootstrap entry rejected: %v", err)
	}
	want := []net.IP{net.ParseIP("9.9.9.9"), net.ParseIP("2606:4700::1111"), net.ParseIP("149.112.112.112")}
	got := st.Addresses()
	if len(got) != len(want) {
		t.Fatalf("Addresses() = %v, want %v", got, want)
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Errorf("Addresses()[%d] = %v, want %v (the stamp address first, then the bootstrap list)", i, got[i], want[i])
		}
	}
}

// TestParseAddressCanonicalForm: a plain, DNSCrypt or relay address is
// stored in one form — the port in decimal without leading zeros, an IPv6
// literal bracketed — so re-encoding reads the same stamp.  A bracketed
// IPv6 literal without a port is the default-port form (and, on a relay
// stamp, still missing its mandatory port).
func TestParseAddressCanonicalForm(t *testing.T) {
	plain := func(addr string) string {
		bin := newStampHeader(byte(ProtoPlain), 0)
		return stampPrefix + base64.RawURLEncoding.EncodeToString(append(append(bin, byte(len(addr))), addr...)) //nolint:gosec // G115: test vector
	}
	dnscrypt := func(addr string) string {
		bin := newStampHeader(byte(ProtoDNSCrypt), 0)
		bin = append(bin, byte(len(addr))) //nolint:gosec // G115: test vector
		bin = append(bin, addr...)
		bin = append(bin, byte(32))
		bin = append(bin, make([]byte, 32)...)
		const provider = "2.dnscrypt-cert.example.com"
		return stampPrefix + base64.RawURLEncoding.EncodeToString(append(append(bin, byte(len(provider))), provider...)) //nolint:gosec // G115: test vector
	}
	for _, tc := range []struct{ label, stamp, want string }{
		{"plain bracketed IPv6, default port", plain("[2001:db8::1]"), "[2001:db8::1]:53"},
		{"plain leading-zero port", plain("192.0.2.1:00053"), "192.0.2.1:53"},
		{"DNSCrypt bracketed IPv6, default port", dnscrypt("[2001:db8::1]"), "[2001:db8::1]:443"},
		{"DNSCrypt leading-zero port", dnscrypt("192.0.2.1:0443"), "192.0.2.1:443"},
	} {
		st, err := Parse(tc.stamp)
		if err != nil {
			t.Errorf("%s: %v", tc.label, err)
			continue
		}
		if st.Address != tc.want {
			t.Errorf("%s: address = %q, want %q", tc.label, st.Address, tc.want)
		}
		if again, err := Parse(st.String()); err != nil || again.Address != tc.want {
			t.Errorf("%s: re-encoded stamp does not read back: %v", tc.label, err)
		}
	}
	if _, err := Parse(plain("[::1]:x")); !errors.Is(err, ErrInvalidPort) {
		t.Errorf("non-numeric port: err = %v, want ErrInvalidPort", err)
	}

	// A secure stamp's address takes the same form, and its re-encoding is
	// stable across further round trips (the port moves onto the name once).
	st, err := Parse(secureStamp(ProtoDOT, "192.0.2.1:00853", [][]byte{make([]byte, 32)}, "dot.example.com", ""))
	if err != nil {
		t.Fatalf("DoT stamp with a leading-zero address port: %v", err)
	}
	if st.Address != "192.0.2.1:853" {
		t.Errorf("DoT address = %q, want the port in canonical form", st.Address)
	}
	once, err := st.MarshalStamp()
	if err != nil {
		t.Fatal(err)
	}
	twice, err := Parse(once)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := twice.MarshalStamp(); err != nil || again != once {
		t.Errorf("DoT re-encoding is not stable: %q -> %q (%v)", once, again, err)
	}
}

// TestServerAddr pins where the dial endpoint's port comes from: either
// field may carry it (draft-denis-dns-stamps §4.3.2) — public stamp lists put
// it on the provider name, and dropping it sent DoT/DoQ upstreams to the
// default port.
func TestServerAddr(t *testing.T) {
	hash := make([]byte, 32)
	for _, tc := range []struct {
		proto   ProtoType
		addr    string
		name    string
		want    string
		wantURL string
	}{
		{ProtoDOT, "192.0.2.1", "dot.example.com", "192.0.2.1:853", ""},
		{ProtoDOT, "192.0.2.1", "dot.example.com:8533", "192.0.2.1:8533", ""},
		{ProtoDOT, "192.0.2.1:8533", "dot.example.com", "192.0.2.1:8533", ""},
		{ProtoDOT, "", "dot.example.com", "dot.example.com:853", ""},
		{ProtoDOT, "[2001:db8::1]", "dot.example.com", "[2001:db8::1]:853", ""},
		{ProtoDOQ, "192.0.2.1", "doq.example.com", "192.0.2.1:853", ""},
		{ProtoDOH, "192.0.2.1", "doh.example.com", "", "https://doh.example.com:443/dns-query"},
		{ProtoDOH, "192.0.2.1:8443", "doh.example.com", "", "https://doh.example.com:8443/dns-query"},
		{ProtoDOH, "192.0.2.1", "doh.example.com:8443", "", "https://doh.example.com:8443/dns-query"},
		{ProtoDOH, "[2001:db8::1]", "", "", "https://[2001:db8::1]:443/dns-query"},
	} {
		st, err := Parse(secureStamp(tc.proto, tc.addr, [][]byte{hash}, tc.name, "/dns-query"))
		if err != nil {
			t.Errorf("%d addr=%q name=%q: %v", tc.proto, tc.addr, tc.name, err)
			continue
		}
		if tc.want != "" && st.ServerAddr() != tc.want {
			t.Errorf("%d addr=%q name=%q: ServerAddr() = %q, want %q", tc.proto, tc.addr, tc.name, st.ServerAddr(), tc.want)
		}
		if tc.wantURL != "" && st.UpstreamAddr() != tc.wantURL {
			t.Errorf("DoH addr=%q name=%q: UpstreamAddr() = %q, want %q", tc.addr, tc.name, st.UpstreamAddr(), tc.wantURL)
		}
	}
}

// TestMarshalStampRejectsMalformedHostname: the encoder runs the same
// hostname rule set, so a hand-built stamp (CLI --encode) cannot emit a
// name the parser refuses.
func TestMarshalStampRejectsMalformedHostname(t *testing.T) {
	for _, proto := range []ProtoType{ProtoDOH, ProtoDOT, ProtoDOQ, ProtoODoHTarget} {
		s := &DNSStamp{Proto: proto, Address: "192.0.2.1", ProviderName: "dot.example.com\n"}
		if _, err := s.MarshalStamp(); !errors.Is(err, ErrInvalidHostname) {
			t.Errorf("proto %d: err = %v, want ErrInvalidHostname", proto, err)
		}
	}
	// A DNSCrypt provider name is queried as a DNS name: an IDN is stored
	// in A-label form, the form the DNS answer needs (§5.4).
	s := &DNSStamp{Proto: ProtoDNSCrypt, Address: "192.0.2.1:443", PublicKey: make([]byte, 32), ProviderName: "bücher.example"}
	out, err := s.MarshalStamp()
	if err != nil {
		t.Fatalf("IDN DNSCrypt provider name rejected: %v", err)
	}
	if st, err := Parse(out); err != nil || st.ProviderName != "xn--bcher-kva.example" {
		t.Errorf("IDN provider name stored as %q (%v), want the A-label form", st.ProviderName, err)
	}
}

// TestParse_UnbracketedIPv6AddressRejected: an IPv6 literal is bracketed
// (draft-denis-dns-stamps §4.1).  Splitting the unbracketed form at the last
// colon would read "::1:53" as the address ::1 — a different host than the
// literal names.
func TestParse_UnbracketedIPv6AddressRejected(t *testing.T) {
	plain := func(addr string) string {
		bin := newStampHeader(byte(ProtoPlain), 0)
		bin = append(bin, byte(len(addr))) //nolint:gosec // G115: test vector
		return stampPrefix + base64.RawURLEncoding.EncodeToString(append(bin, addr...))
	}
	for _, addr := range []string{"::1:53", "::1", "2001:db8::1"} {
		if _, err := Parse(plain(addr)); err == nil {
			t.Errorf("Parse(plain stamp with address %q) succeeded, want a rejection", addr)
		}
	}
	if s, err := Parse(plain("[::1]:53")); err != nil || s.Address != "[::1]:53" {
		t.Errorf("Parse([::1]:53) = %q, %v — want the bracketed form accepted", s.Address, err)
	}
}

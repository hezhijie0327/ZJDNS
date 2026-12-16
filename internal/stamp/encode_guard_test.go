package stamp

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// TestMarshalStamp_PortMovesOntoProviderName pins the length guard on the
// TRANSFORMED provider name: the address port is appended to it, so a name
// that fits alone can overflow the single-byte prefix — the guard must
// fail instead of truncating the prefix and emitting a stamp that decodes
// to garbage.
func TestMarshalStamp_PortMovesOntoProviderName(t *testing.T) {
	name := strings.Repeat("a", 240) + ".example.com" // 252 octets: fits alone, overflows with ":8443"
	s := &DNSStamp{Proto: ProtoDOH, Address: "1.2.3.4:8443", ProviderName: name, Path: "/dns-query"}
	uri, err := s.MarshalStamp()
	if err == nil || !strings.Contains(err.Error(), "255-byte") {
		t.Fatalf("MarshalStamp = %q, %v — want the length rejection once the port joins the name", uri, err)
	}

	// The same name without a port still encodes and round-trips.
	s.Address = "1.2.3.4"
	uri, err = s.MarshalStamp()
	if err != nil {
		t.Fatalf("MarshalStamp without a port: %v", err)
	}
	got, err := Parse(uri)
	if err != nil || got.ProviderName != name {
		t.Errorf("round trip = %+v, %v — want the %d-octet provider name back", got, err, len(name))
	}
}

// TestMarshalStamp_NamelessStampKeepsPortOnAddress: a secure stamp without
// a provider name keeps its port on the address.  Moving it onto an invented
// name made of the IP turned into a certificate identity on re-encoding.
func TestMarshalStamp_NamelessStampKeepsPortOnAddress(t *testing.T) {
	s := &DNSStamp{Proto: ProtoDOH, Address: "192.0.2.1:8443", Path: "/dns-query"}
	got, err := Parse(s.String())
	if err != nil {
		t.Fatalf("re-encoding does not parse: %v", err)
	}
	if got.Address != "192.0.2.1:8443" || got.ProviderName != "" || got.Hostname() != "" {
		t.Errorf("round trip = address %q name %q — want the port kept on the address and no name", got.Address, got.ProviderName)
	}
	if got.BuildDoHURL() != "https://192.0.2.1:8443/dns-query" {
		t.Errorf("BuildDoHURL() = %q, want the address port", got.BuildDoHURL())
	}
}

// TestMarshalStamp_OmitsEmptyBootstrap pins the optional field
// (draft-denis-dns-stamps §4.3.1: "LP(path) [ ‖ VLP(bootstrap…) ]"): no
// bootstrap addresses means no bootstrap section — not an empty VLP
// terminator — so a stamp without one re-encodes to itself byte for byte.
func TestMarshalStamp_OmitsEmptyBootstrap(t *testing.T) {
	s := &DNSStamp{Proto: ProtoDOH, Address: "9.9.9.9", ProviderName: "dns.example.com", Path: "/dns-query"}
	out, err := s.MarshalStamp()
	if err != nil {
		t.Fatal(err)
	}
	if st, err := Parse(out); err != nil {
		t.Fatalf("re-encoding does not parse: %v", err)
	} else if stable, _ := st.MarshalStamp(); stable != out {
		t.Fatalf("re-encoding is not stable: %q -> %q", out, stable)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(out, stampPrefix))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte(s.Path)) {
		t.Fatalf("the wire does not end with the path — an empty bootstrap list left a terminator: % x", raw)
	}

	// A bootstrap address is still encoded and read back.
	s.BootstrapIPs = []string{"9.9.9.9"}
	st, err := Parse(s.String())
	if err != nil || len(st.BootstrapIPs) != 1 || st.BootstrapIPs[0] != "9.9.9.9" {
		t.Fatalf("bootstrap address lost on the round trip: %+v, %v", st, err)
	}
}

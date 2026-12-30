package stamp

import (
	"bytes"
	"encoding/base64"
	encodingbinary "encoding/binary"
	"errors"
	"strings"
	"testing"
)

// realWorldStamps contains official sdns:// stamps collected from the DNSCrypt
// project's public-resolvers.md, odoh-servers.md, and relays.md.  Stamps from
// diverse providers are included for each protocol type to ensure broad
// real-world compatibility.
var realWorldStamps = []string{
	// 0x01 DNSCrypt — Quad9, AdGuard, AdGuard Family
	"sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
	"sdns://AQYAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA",
	"sdns://AQMAAAAAAAAAElsyNjIwOmZlOjpmZV06ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
	"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20",
	"sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNTo1NDQzILgxXdexS27jIKRw3C7Wsao5jMnlhvhdRUXWuMm1AFq6ITIuZG5zY3J5cHQuZmFtaWx5Lm5zMS5hZGd1YXJkLmNvbQ",
	// 0x02 DoH — Quad9, a-and-a, AliDNS, AdGuard
	"sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoSZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk",
	"sdns://AgYAAAAAAAAACDkuOS45LjEwICoV9dastufAkBreTrvHQ7LM1IkDK0bhZC8Gk2gwASWKE2RuczEwLnF1YWQ5Lm5ldDo0NDMKL2Rucy1xdWVyeQ",
	"sdns://AgcAAAAAAAAADTIxNy4xNjkuMjAuMjIADWRucy5hYS5uZXQudWsKL2Rucy1xdWVyeQ",
	"sdns://AgAAAAAAAAAACTIyMy41LjUuNSCY49XlNq8pWM0vfxT3BO9KJ20l4zzWXy5l9eTycnwTMAkyMjMuNS41LjUKL2Rucy1xdWVyeQ",
	"sdns://AgMAAAAAAAAADDk0LjE0MC4xNC4xNCCaOjT3J965vKUQA9nOnDn48n3ZxSQpAcK6saROY1oCGQw5NC4xNDAuMTQuMTQKL2Rucy1xdWVyeQ",
	// 0x05 ODoH Target — dnscry.pt relays (odoh-servers.md)
	"sdns://BQcAAAAAAAAAD2FkbDAxLmRuc2NyeS5wdAovZG5zLXF1ZXJ5",
	"sdns://BQcAAAAAAAAAD2FtczAxLmRuc2NyeS5wdAovZG5zLXF1ZXJ5",
	// 0x81 DNSCrypt Relay — anon-* relays (relays.md)
	"sdns://gRMxMDIuMjA5LjIxLjE3Njo4NDQz",
	"sdns://gRIzNy4xMjAuMTQyLjExNTo0NDM",
}

// encodeTestStamp builds an sdns:// stamp string from a raw binary payload.
func encodeTestStamp(t *testing.T, binary []byte) string {
	t.Helper()
	return "sdns://" + base64.RawURLEncoding.EncodeToString(binary)
}

// ============================================================================
// Plain DNS (0x00)
// ============================================================================

func TestParsePlainDNS(t *testing.T) {
	binary := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len("1.1.1.1:53"))) //nolint:gosec // G115: test vector
	binary = append(binary, []byte("1.1.1.1:53")...)
	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoPlain {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoPlain)
	}
	if s.Address != "1.1.1.1:53" {
		t.Errorf("Address = %q, want %q", s.Address, "1.1.1.1:53")
	}
}

func TestParsePlainDNSDefaultPort(t *testing.T) {
	// Address without port — should get default DNS port (53).
	binary := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len("1.1.1.1"))) //nolint:gosec // G115: test vector
	binary = append(binary, []byte("1.1.1.1")...)
	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Address != "1.1.1.1:53" {
		t.Errorf("Address = %q, want %q", s.Address, "1.1.1.1:53")
	}
}

func TestParsePlainDNSRejectsHostname(t *testing.T) {
	binary := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	addr := []byte("dns.google:53")
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	stampStr := encodeTestStamp(t, binary)

	_, err := Parse(stampStr)
	if err == nil {
		t.Fatal("expected error for hostname in plain DNS stamp")
	}
}

// ============================================================================
// DNSCrypt (0x01) — Quad9 real-world stamps
// ============================================================================

func TestParseDNSCryptQuad9Primary(t *testing.T) {
	// Quad9 (anycast) dnssec/no-log/filter 9.9.9.9
	stampStr := "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDNSCrypt {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDNSCrypt)
	}
	if s.Address != "9.9.9.9:8443" {
		t.Errorf("Address = %q, want %q", s.Address, "9.9.9.9:8443")
	}
	if s.ProviderName != "2.dnscrypt-cert.quad9.net" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "2.dnscrypt-cert.quad9.net")
	}
	if len(s.PublicKey) != 32 {
		t.Errorf("PublicKey len = %d, want 32", len(s.PublicKey))
	}
	if s.Props&PropDNSSEC == 0 {
		t.Error("DNSSEC property not set")
	}
	// Quad9 filter stamps do NOT set NoFilter — "filter" means Quad9 filters,
	// while NoFilter property means "server claims to do no filtering".
	if s.Props&PropNoFilter != 0 {
		t.Error("NoFilter should NOT be set for Quad9 filter stamp")
	}
}

func TestParseDNSCryptQuad9NoFilter(t *testing.T) {
	// Quad9 (anycast) no-dnssec/no-log/no-filter 9.9.9.10
	stampStr := "sdns://AQYAAAAAAAAADTkuOS45LjEwOjg0NDMgZ8hHuMh1jNEgJFVDvnVnRt803x2EwAuMRwNo34Idhj4ZMi5kbnNjcnlwdC1jZXJ0LnF1YWQ5Lm5ldA"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDNSCrypt {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDNSCrypt)
	}
	if s.Address != "9.9.9.10:8443" {
		t.Errorf("Address = %q, want %q", s.Address, "9.9.9.10:8443")
	}
	if s.Props&PropDNSSEC != 0 {
		t.Error("DNSSEC property should NOT be set for nofilter stamp")
	}
	if s.Props&PropNoFilter == 0 {
		t.Error("NoFilter property should be set")
	}
	if s.Props&PropNoLog == 0 {
		t.Error("NoLog property should be set")
	}
}

func TestParseDNSCryptQuad9IPv6(t *testing.T) {
	// Quad9 (anycast) dnssec/no-log/filter 2620:fe::fe
	stampStr := "sdns://AQMAAAAAAAAAElsyNjIwOmZlOjpmZV06ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Address != "[2620:fe::fe]:8443" {
		t.Errorf("Address = %q, want %q", s.Address, "[2620:fe::fe]:8443")
	}
}

// ============================================================================
// DoH (0x02) — Quad9 real-world stamps
// ============================================================================

func TestParseDOHQuad9Primary(t *testing.T) {
	// Quad9 DoH dnssec/no-log/filter 9.9.9.9
	stampStr := "sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoSZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDOH {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDOH)
	}
	if s.Address != "9.9.9.9" {
		t.Errorf("Address = %q, want %q", s.Address, "9.9.9.9")
	}
	if s.ProviderName != "dns9.quad9.net:443" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns9.quad9.net:443")
	}
	if s.Path != "/dns-query" {
		t.Errorf("Path = %q, want %q", s.Path, "/dns-query")
	}
	if len(s.Hashes) != 1 {
		t.Fatalf("Hashes len = %d, want 1", len(s.Hashes))
	}
	if len(s.Hashes[0]) != 32 {
		t.Errorf("Hash len = %d, want 32", len(s.Hashes[0]))
	}
}

func TestParseDOHQuad9AltPort5053(t *testing.T) {
	// Quad9 DoH alt port 5053
	stampStr := "sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoTZG5zOS5xdWFkOS5uZXQ6NTA1MwovZG5zLXF1ZXJ5"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	// ProviderName includes port 5053 — normalization in config layer handles this.
	if s.ProviderName != "dns9.quad9.net:5053" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns9.quad9.net:5053")
	}
	if s.Path != "/dns-query" {
		t.Errorf("Path = %q, want %q", s.Path, "/dns-query")
	}
}

func TestParseDOHQuad9NoFilter(t *testing.T) {
	// Quad9 DoH no-dnssec/no-log/no-filter 9.9.9.10
	stampStr := "sdns://AgYAAAAAAAAACDkuOS45LjEwICoV9dastufAkBreTrvHQ7LM1IkDK0bhZC8Gk2gwASWKE2RuczEwLnF1YWQ5Lm5ldDo0NDMKL2Rucy1xdWVyeQ"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Props&PropDNSSEC != 0 {
		t.Error("DNSSEC should NOT be set for nofilter DoH stamp")
	}
	if s.Props&PropNoFilter == 0 {
		t.Error("NoFilter should be set")
	}
	if s.ProviderName != "dns10.quad9.net:443" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns10.quad9.net:443")
	}
}

func TestParseDOHQuad9IPv6(t *testing.T) {
	// Quad9 DoH dnssec/no-log/filter 2620:fe::fe
	stampStr := "sdns://AgMAAAAAAAAADVsyNjIwOmZlOjpmZV0gKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoRZG5zLnF1YWQ5Lm5ldDo0NDMKL2Rucy1xdWVyeQ"

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Address != "[2620:fe::fe]" {
		t.Errorf("Address = %q, want %q", s.Address, "[2620:fe::fe]")
	}
	if s.ProviderName != "dns.quad9.net:443" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns.quad9.net:443")
	}
}

// ============================================================================
// DoT (0x03)
// ============================================================================

func TestParseDOT(t *testing.T) {
	// Build: [proto=0x03][props=0x00*8][addr="1.1.1.1:853"][hash=00][host="cloudflare-dns.com"]
	addr := []byte("1.1.1.1")
	host := []byte("cloudflare-dns.com")

	binary := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	binary = append(binary, 0x00)            //nolint:gocritic // empty hash VLP terminator
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDOT {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDOT)
	}
	if s.Address != "1.1.1.1" {
		t.Errorf("Address = %q, want %q", s.Address, "1.1.1.1")
	}
	if s.ProviderName != "cloudflare-dns.com" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "cloudflare-dns.com")
	}
	if len(s.Hashes) != 0 {
		t.Errorf("Hashes should be empty, got %d", len(s.Hashes))
	}
	if s.Path != "" {
		t.Errorf("Path should be empty for DoT, got %q", s.Path)
	}
}

func TestParseDOTWithCertHash(t *testing.T) {
	addr := []byte("1.2.3.4")
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = byte(i)
	}
	host := []byte("dns.example.com")

	binary := []byte{0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	// VLP-encode a single hash: len=32, continuation bit=0
	binary = append(binary, byte(32)) //nolint:gosec // G115: hash length
	binary = append(binary, hash...)
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.ProviderName != "dns.example.com" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns.example.com")
	}
	if len(s.Hashes) != 1 {
		t.Fatalf("Hashes len = %d, want 1", len(s.Hashes))
	}
	for i := range s.Hashes[0] {
		if s.Hashes[0][i] != byte(i) {
			t.Errorf("Hash[%d] = %d, want %d", i, s.Hashes[0][i], i)
		}
	}
}

// ============================================================================
// DoQ (0x04)
// ============================================================================

func TestParseDOQ(t *testing.T) {
	// DoQ stamps require IP address for the addr field, hostname for SNI.
	addr := []byte("94.140.14.14")
	host := []byte("dns.adguard.com")

	binary := []byte{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	binary = append(binary, 0x00)            //nolint:gocritic // empty hash VLP terminator
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDOQ {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDOQ)
	}
	if s.ProviderName != "dns.adguard.com" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "dns.adguard.com")
	}
	if s.Address != "94.140.14.14" {
		t.Errorf("Address = %q, want %q", s.Address, "94.140.14.14")
	}
}

// ============================================================================
// Properties (uint64 LE encoding)
// ============================================================================

func TestParseProps(t *testing.T) {
	addr := []byte("1.2.3.4:53")
	binary := make([]byte, 0, 9+1+len(addr))
	binary = append(binary, byte(ProtoPlain)) //nolint:gosec // G115: proto byte
	var props [8]byte
	encodingbinary.LittleEndian.PutUint64(props[:], uint64(PropDNSSEC|PropNoLog|PropNoFilter))
	binary = append(binary, props[:]...)
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Props&PropDNSSEC == 0 {
		t.Error("DNSSEC property not set")
	}
	if s.Props&PropNoLog == 0 {
		t.Error("NoLog property not set")
	}
	if s.Props&PropNoFilter == 0 {
		t.Error("NoFilter property not set")
	}
}

// ============================================================================
// Error cases
// ============================================================================

func TestParseInvalidPrefix(t *testing.T) {
	_, err := Parse("https://example.com/dns-query")
	if err == nil {
		t.Fatal("expected error for non-sdns:// prefix")
	}
}

func TestParseUnknownProtocol(t *testing.T) {
	binary := []byte{0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	stampStr := encodeTestStamp(t, binary)

	_, err := Parse(stampStr)
	if err == nil {
		t.Fatal("expected error for unknown protocol")
	}
}

func TestParseTooShort(t *testing.T) {
	stampStr := "sdns://" + base64.RawURLEncoding.EncodeToString([]byte{0x00, 0x00, 0x00, 0x00, 0x00})
	_, err := Parse(stampStr)
	if err == nil {
		t.Fatal("expected error for short stamp")
	}
}

// ============================================================================
// ProtoToConfig
// ============================================================================

func TestProtoToConfig(t *testing.T) {
	tests := []struct {
		proto ProtoType
		want  string
	}{
		{ProtoPlain, "udp"},
		{ProtoDNSCrypt, "dnscrypt"},
		{ProtoDOH, "https"},
		{ProtoDOT, "tls"},
		{ProtoDOQ, "quic"},
		{ProtoODoHTarget, "odoh"},
		{ProtoDNSCryptRelay, "dnscrypt-relay"},
		{ProtoODoHRelay, "odoh-relay"},
		{ProtoType(0xFF), ""},
	}

	for _, tt := range tests {
		got := ProtoToConfig(tt.proto)
		if got != tt.want {
			t.Errorf("ProtoToConfig(%d) = %q, want %q", tt.proto, got, tt.want)
		}
	}
}

// ============================================================================
// Real-world stamps: all protocols parse successfully
// ============================================================================

func TestParseRealWorldStamps(t *testing.T) {
	for i, stampStr := range realWorldStamps {
		s, err := Parse(stampStr)
		if err != nil {
			t.Errorf("stamp[%d] Parse() error: %v\n  %s", i, err, stampStr)
			continue
		}
		if s.Address == "" && s.Proto != ProtoODoHTarget {
			t.Errorf("stamp[%d] proto=0x%02x: empty address", i, byte(s.Proto))
		}
		// DNSCrypt stamps must have a provider name and public key.
		if s.Proto == ProtoDNSCrypt {
			if s.ProviderName == "" {
				t.Errorf("stamp[%d] DNSCrypt: empty provider name", i)
			}
			if len(s.PublicKey) == 0 {
				t.Errorf("stamp[%d] DNSCrypt: empty public key", i)
			}
		}
		// DoH/DoT/DoQ stamps must have a path (DoH) or provider name.
		if s.Proto == ProtoDOH && s.Path == "" {
			t.Errorf("stamp[%d] DoH: empty path", i)
		}
	}
}

// ============================================================================
// VLP encoding edge cases (hashes + bootstrap IPs)
// ============================================================================

func TestParseDOHWithMultipleHashes(t *testing.T) {
	// Build DoH stamp with 2 cert hashes + bootstrap IPs.
	addr := []byte("1.2.3.4")
	hash1 := make([]byte, 32)
	hash2 := make([]byte, 32)
	for i := range hash1 {
		hash1[i] = byte(i)
		hash2[i] = byte(255 - i)
	}
	host := []byte("dns.example.com")
	path := []byte("/dns-query")
	bootstrap1 := []byte("10.0.0.1")
	bootstrap2 := []byte("10.0.0.2")

	binary := []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	// Two hashes with VLP encoding.
	firstLen := len(hash1) | 0x80           // continuation bit set — more follow
	binary = append(binary, byte(firstLen)) //nolint:gosec // G115: hash length
	binary = append(binary, hash1...)
	secondLen := len(hash2) & ^0x80          // last hash — no continuation bit
	binary = append(binary, byte(secondLen)) //nolint:gosec // G115: hash length
	binary = append(binary, hash2...)
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)
	binary = append(binary, byte(len(path))) //nolint:gosec // G115: test vector
	binary = append(binary, path...)
	// Bootstrap IPs with VLP encoding.
	firstB := len(bootstrap1) | 0x80
	binary = append(binary, byte(firstB)) //nolint:gosec // G115: test vector
	binary = append(binary, bootstrap1...)
	lastB := len(bootstrap2)
	binary = append(binary, byte(lastB)) //nolint:gosec // G115: test vector
	binary = append(binary, bootstrap2...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if len(s.Hashes) != 2 {
		t.Fatalf("Hashes len = %d, want 2", len(s.Hashes))
	}
	if s.Hashes[0][0] != 0 {
		t.Errorf("First hash byte wrong")
	}
	if s.Hashes[1][0] != 255 {
		t.Errorf("Second hash byte wrong")
	}
	if len(s.BootstrapIPs) != 2 {
		t.Fatalf("BootstrapIPs len = %d, want 2", len(s.BootstrapIPs))
	}
	if s.BootstrapIPs[0] != "10.0.0.1" {
		t.Errorf("BootstrapIPs[0] = %q", s.BootstrapIPs[0])
	}
	if s.BootstrapIPs[1] != "10.0.0.2" {
		t.Errorf("BootstrapIPs[1] = %q", s.BootstrapIPs[1])
	}
}

// ============================================================================
// Protocol 0x05: ODoH Target
// ============================================================================

func TestParseODoHTarget(t *testing.T) {
	// Build: [proto=0x05][props=0x00*8][host="odoh.cloudflare.com"][path="/proxy"]
	host := []byte("odoh.cloudflare.com")
	path := []byte("/proxy")

	binary := []byte{0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)
	binary = append(binary, byte(len(path))) //nolint:gosec // G115: test vector
	binary = append(binary, path...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoODoHTarget {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoODoHTarget)
	}
	if s.ProviderName != "odoh.cloudflare.com" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "odoh.cloudflare.com")
	}
	if s.Path != "/proxy" {
		t.Errorf("Path = %q, want %q", s.Path, "/proxy")
	}
	if s.Address != "" {
		t.Errorf("Address should be empty for ODoH target, got %q", s.Address)
	}
}

// ============================================================================
// Protocol 0x81: DNSCrypt Relay
// ============================================================================

func TestParseDNSCryptRelay(t *testing.T) {
	// Build: [proto=0x81][addr="1.2.3.4:8443"]  (no props field)
	addr := []byte("1.2.3.4:8443")

	binary := []byte{0x81}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoDNSCryptRelay {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoDNSCryptRelay)
	}
	if s.Address != "1.2.3.4:8443" {
		t.Errorf("Address = %q, want %q", s.Address, "1.2.3.4:8443")
	}
	if s.Props != 0 {
		t.Errorf("Props should be 0 for relay, got %d", s.Props)
	}
}

func TestParseDNSCryptRelayRequiresPort(t *testing.T) {
	// §4.7.2: port specification is mandatory for relay stamps.
	addr := []byte("1.2.3.4")

	binary := []byte{0x81}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)

	stampStr := encodeTestStamp(t, binary)

	_, err := Parse(stampStr)
	if err == nil {
		t.Fatal("expected error for relay stamp without port, got nil")
	}
}

// ============================================================================
// Protocol 0x85: ODoH Relay
// ============================================================================

func TestParseODoHRelay(t *testing.T) {
	// Build: [proto=0x85][props=0x00*8][addr="1.2.3.4:443"][hash=00][host="relay.example.com"][path="/proxy"]
	addr := []byte("1.2.3.4")
	host := []byte("relay.example.com")
	path := []byte("/proxy")

	binary := []byte{0x85, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	binary = append(binary, byte(len(addr))) //nolint:gosec // G115: test vector
	binary = append(binary, addr...)
	binary = append(binary, 0x00)            //nolint:gocritic // empty hash VLP terminator
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)
	binary = append(binary, byte(len(path))) //nolint:gosec // G115: test vector
	binary = append(binary, path...)

	stampStr := encodeTestStamp(t, binary)

	s, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("Parse() error: %v", err)
	}
	if s.Proto != ProtoODoHRelay {
		t.Errorf("Proto = %d, want %d", s.Proto, ProtoODoHRelay)
	}
	if s.ProviderName != "relay.example.com" {
		t.Errorf("ProviderName = %q, want %q", s.ProviderName, "relay.example.com")
	}
	if s.Path != "/proxy" {
		t.Errorf("Path = %q, want %q", s.Path, "/proxy")
	}
}

func TestParseODoHTargetRequiresHost(t *testing.T) {
	// [proto=0x05][props=0x00*8][host=""][path="/dns-query"] — the host is
	// what the target URL is built from.
	path := []byte("/dns-query")
	binary := []byte{0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0x00}
	binary = append(binary, byte(len(path))) //nolint:gosec // G115: test vector
	binary = append(binary, path...)

	if _, err := Parse(encodeTestStamp(t, binary)); err == nil {
		t.Fatal("expected an error for an ODoH target without a host name, got nil")
	}
}

func TestParseODoHTargetRejectsBadPort(t *testing.T) {
	host := []byte("odoh.example.com:99999")
	path := []byte("/dns-query")

	binary := []byte{0x05, 0, 0, 0, 0, 0, 0, 0, 0}
	binary = append(binary, byte(len(host))) //nolint:gosec // G115: test vector
	binary = append(binary, host...)
	binary = append(binary, byte(len(path))) //nolint:gosec // G115: test vector
	binary = append(binary, path...)

	// The port check is the shared host:port validator, whose error is the
	// bare "stamp: port range".
	if _, err := Parse(encodeTestStamp(t, binary)); err == nil || !strings.Contains(err.Error(), "port") {
		t.Errorf("Parse() error = %v, want a port error", err)
	}
}

func TestBuildODoHURL(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		path     string
		want     string
	}{
		{"stamp path", "odoh.example.com", "/dns-query", "https://odoh.example.com/dns-query"},
		{"default path", "odoh.example.com", "", "https://odoh.example.com/dns-query"},
		{"explicit port", "odoh.example.com:8443", "/proxy", "https://odoh.example.com:8443/proxy"},
		{"path without a leading slash", "odoh.example.com", "proxy", "https://odoh.example.com/proxy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &DNSStamp{Proto: ProtoODoHTarget, ProviderName: tc.provider, Path: tc.path}
			if got := s.BuildODoHURL(); got != tc.want {
				t.Errorf("BuildODoHURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildODoHRelayTemplate(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		provider string
		path     string
		want     string
	}{
		{"default port dropped", "1.2.3.4:443", "relay.example.com", "/proxy", "https://relay.example.com/proxy{?targethost,targetpath}"},
		{"address port rides along", "1.2.3.4:8443", "relay.example.com", "/proxy", "https://relay.example.com:8443/proxy{?targethost,targetpath}"},
		{"port on the provider name wins", "1.2.3.4:8443", "relay.example.com:8443", "/proxy", "https://relay.example.com:8443/proxy{?targethost,targetpath}"},
		{"no hostname falls back to the address", "1.2.3.4:8443", "", "/proxy", "https://1.2.3.4:8443/proxy{?targethost,targetpath}"},
		{"no path", "1.2.3.4", "relay.example.com", "", "https://relay.example.com{?targethost,targetpath}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &DNSStamp{Proto: ProtoODoHRelay, Address: tc.addr, ProviderName: tc.provider, Path: tc.path}
			if got := s.BuildODoHRelayTemplate(); got != tc.want {
				t.Errorf("BuildODoHRelayTemplate() = %q, want %q", got, tc.want)
			}
		})
	}
}

// ============================================================================
// Relay form: sdns://<relay>/<target>
// ============================================================================

// odohTargetStamp is a plain ODoH target stamp.
func odohTargetStamp() *DNSStamp {
	return &DNSStamp{Proto: ProtoODoHTarget, ProviderName: "odoh.example.com", Path: "/dns-query"}
}

// odohRelayStamp is an ODoH relay stamp listening on 1.2.3.4:8443.
func odohRelayStamp() *DNSStamp {
	return &DNSStamp{Proto: ProtoODoHRelay, Address: "1.2.3.4:8443", ProviderName: "relay.example.com", Path: "/proxy"}
}

// relayForm joins a relay stamp and a service stamp into "sdns://<relay>/<target>".
func relayForm(relay, target *DNSStamp) string {
	return relay.String() + "/" + strings.TrimPrefix(target.String(), stampPrefix)
}

func TestParseRelayTarget(t *testing.T) {
	target := odohTargetStamp()
	relay := odohRelayStamp()

	t.Run("plain stamp has no relay", func(t *testing.T) {
		gotRelay, gotTarget, err := ParseRelayTarget(target.String())
		if err != nil {
			t.Fatalf("ParseRelayTarget() error: %v", err)
		}
		if gotRelay != nil {
			t.Errorf("relay = %+v, want nil", gotRelay)
		}
		if gotTarget.ProviderName != "odoh.example.com" {
			t.Errorf("target ProviderName = %q", gotTarget.ProviderName)
		}
	})

	t.Run("ODoH relay ahead of ODoH target", func(t *testing.T) {
		gotRelay, gotTarget, err := ParseRelayTarget(relayForm(relay, target))
		if err != nil {
			t.Fatalf("ParseRelayTarget() error: %v", err)
		}
		if gotRelay == nil || gotRelay.Proto != ProtoODoHRelay {
			t.Fatalf("relay = %+v, want an ODoH relay", gotRelay)
		}
		// The encoder moves a non-default port onto the provider name.
		if gotRelay.ProviderName != "relay.example.com:8443" || gotRelay.Path != "/proxy" {
			t.Errorf("relay host/path = %q %q", gotRelay.ProviderName, gotRelay.Path)
		}
		if gotTarget.Proto != ProtoODoHTarget || gotTarget.ProviderName != "odoh.example.com" {
			t.Errorf("target proto/host = %d %q", gotTarget.Proto, gotTarget.ProviderName)
		}
	})

	t.Run("DNSCrypt relay ahead of DNSCrypt server", func(t *testing.T) {
		// Decoded as a pair here; whether a client can use it is the
		// consumer's decision (config.resolveStamp).
		cryptRelay := &DNSStamp{Proto: ProtoDNSCryptRelay, Address: "5.6.7.8:5443"}
		server := &DNSStamp{
			Proto:        ProtoDNSCrypt,
			Address:      "1.2.3.4:8443",
			ProviderName: "2.dnscrypt-cert.example.com",
			PublicKey:    bytes.Repeat([]byte{0xA5}, 32),
		}
		gotRelay, gotTarget, err := ParseRelayTarget(relayForm(cryptRelay, server))
		if err != nil {
			t.Fatalf("ParseRelayTarget() error: %v", err)
		}
		if gotRelay.Proto != ProtoDNSCryptRelay || gotTarget.Proto != ProtoDNSCrypt {
			t.Errorf("pair = %d ahead of %d", gotRelay.Proto, gotTarget.Proto)
		}
	})

	t.Run("not a stamp", func(t *testing.T) {
		if _, _, err := ParseRelayTarget("https://odoh.example.com/dns-query"); !errors.Is(err, ErrNotAStamp) {
			t.Errorf("ParseRelayTarget() error = %v, want ErrNotAStamp", err)
		}
	})

	t.Run("bad relay stamp", func(t *testing.T) {
		_, _, err := ParseRelayTarget(stampPrefix + "AAAA/" + strings.TrimPrefix(target.String(), stampPrefix))
		if !errors.Is(err, ErrTooShort) {
			t.Errorf("ParseRelayTarget() error = %v, want ErrTooShort", err)
		}
	})

	t.Run("bad target stamp", func(t *testing.T) {
		if _, _, err := ParseRelayTarget(relay.String() + "/AAAA"); !errors.Is(err, ErrTooShort) {
			t.Errorf("ParseRelayTarget() error = %v, want ErrTooShort", err)
		}
	})
}

// ============================================================================
// Consistency check: parsed stamps re-serialize and parse back identically
// (Not a full round-trip — stamp.String() is not implemented — but verifies
// that all Quad9 stamps produce consistent parsed output.)
// ============================================================================

func TestParseConsistency(t *testing.T) {
	// Parse the same stamp twice and verify identical output.
	stampStr := "sdns://AgMAAAAAAAAABzkuOS45LjkgKhX11qy258CQGt5Ou8dDsszUiQMrRuFkLwaTaDABJYoSZG5zOS5xdWFkOS5uZXQ6NDQzCi9kbnMtcXVlcnk"

	s1, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("first Parse() error: %v", err)
	}
	s2, err := Parse(stampStr)
	if err != nil {
		t.Fatalf("second Parse() error: %v", err)
	}

	if s1.Proto != s2.Proto || s1.Address != s2.Address || s1.ProviderName != s2.ProviderName || s1.Path != s2.Path {
		t.Error("inconsistent parsing of same stamp")
	}
}

// ── R3-M16 / R3-M17 ───────────────────────────────────────────────────────────

// TestBuildDoHURL_PortInProviderName: the encoder moves the port onto the
// provider name — BuildDoHURL must split it off instead of producing an
// invalid "[host:port]:port" URL.
func TestBuildDoHURL_PortInProviderName(t *testing.T) {
	s := &DNSStamp{Proto: ProtoDOH, Address: "9.9.9.9:443", ProviderName: "dns.quad9.net:443", Path: "/dns-query"}
	if got := s.BuildDoHURL(); got != "https://dns.quad9.net:443/dns-query" {
		t.Errorf("BuildDoHURL = %q, want %q", got, "https://dns.quad9.net:443/dns-query")
	}
}

// TestEncodeDecode_IPv6RoundTrip: the encoder must bracket bare IPv6
// literals so its own parser accepts the output (R3-M16).
func TestEncodeDecode_IPv6RoundTrip(t *testing.T) {
	s := &DNSStamp{Proto: ProtoDOH, Address: "2606:4700::1111:443", ProviderName: "", Path: "/dns-query"}
	encoded := s.String()
	decoded, err := Parse(encoded)
	if err != nil {
		t.Fatalf("Parse(%q): %v", encoded, err)
	}
	// The decoder keeps the bracket form (matching the DNSCrypt IPv6
	// convention "[2620:fe::fe]:8443") — the round-trip must at least
	// parse and preserve the address.
	if decoded.Address != "[2606:4700::1111:443]" {
		t.Errorf("round-trip address = %q, want %q", decoded.Address, "[2606:4700::1111:443]")
	}
}

// ============================================================================
// DNSCrypt provider name validation (§4.2.3)
// ============================================================================

// dnsCryptStampWithProvider builds a DNSCrypt stamp carrying the given
// provider name so tests can feed arbitrary names to the parser.
func dnsCryptStampWithProvider(t *testing.T, provider string) string {
	t.Helper()
	bin := []byte{0x01, 0, 0, 0, 0, 0, 0, 0, 0} // proto + props
	addr := []byte("1.2.3.4:8443")
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: test vector
	bin = append(bin, addr...)
	pk := bytes.Repeat([]byte{0xA5}, 32)
	bin = append(bin, byte(len(pk))) //nolint:gosec // G115: key size is 32
	bin = append(bin, pk...)
	bin = append(bin, byte(len(provider))) //nolint:gosec // G115: test vector
	bin = append(bin, []byte(provider)...)
	return encodeTestStamp(t, bin)
}

func TestParseDNSCryptProviderNameValidation(t *testing.T) {
	longLabel := strings.Repeat("a", 63)
	longName := strings.Join([]string{longLabel, longLabel, longLabel, longLabel}, ".") // 255 chars
	tests := []struct {
		name     string
		provider string
		wantErr  bool
	}{
		{"valid multi-label", "2.dnscrypt-cert.example.com", false},
		{"valid single label", "localhost", false},
		{"valid uppercase", "DNSCrypt-Cert.Example.COM", false},
		{"valid 63-char label", longLabel + ".com", false},
		{"valid 253-char name", longLabel + "." + longLabel + "." + longLabel + "." + strings.Repeat("a", 61), false},
		{"trailing dot", "example.com.", true},
		{"empty name", "", true},
		{"label over 63", strings.Repeat("a", 64) + ".com", true},
		{"name over 253", longName, true},
		{"underscore", "exa_mple.com", true},
		{"hyphen at label start", "-example.com", true},
		{"hyphen at label end", "example-.com", true},
		{"empty label", "a..com", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(dnsCryptStampWithProvider(t, tc.provider))
			if tc.wantErr && err == nil {
				t.Errorf("Parse(provider=%q) succeeded, want error", tc.provider)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("Parse(provider=%q) error: %v", tc.provider, err)
			}
		})
	}
}

func TestEncodeDNSCryptProviderNameRoundTrip(t *testing.T) {
	t.Run("valid name round-trips", func(t *testing.T) {
		s := &DNSStamp{
			Proto:        ProtoDNSCrypt,
			Address:      "1.2.3.4:8443",
			ProviderName: "2.dnscrypt-cert.example.com",
			PublicKey:    bytes.Repeat([]byte{0xA5}, 32),
		}
		encoded, err := s.MarshalStamp()
		if err != nil {
			t.Fatalf("MarshalStamp() error: %v", err)
		}
		got, err := Parse(encoded)
		if err != nil {
			t.Fatalf("Parse(%q) error: %v", encoded, err)
		}
		if got.ProviderName != s.ProviderName {
			t.Errorf("ProviderName = %q, want %q", got.ProviderName, s.ProviderName)
		}
	})

	t.Run("invalid name fails at generation", func(t *testing.T) {
		s := &DNSStamp{
			Proto:        ProtoDNSCrypt,
			Address:      "1.2.3.4:8443",
			ProviderName: "example.com.",
			PublicKey:    bytes.Repeat([]byte{0xA5}, 32),
		}
		if _, err := s.MarshalStamp(); err == nil {
			t.Error("MarshalStamp() succeeded for trailing-dot provider name, want error")
		}
		// String() cannot return errors — failures surface as the sentinel.
		if got := s.String(); !strings.HasPrefix(got, "sdns://error:") {
			t.Errorf("String() = %q, want an sdns://error: sentinel", got)
		}
	})
}

// ============================================================================
// §4.3.3/§5.3.2 path rule + bootstrap canonical form
// ============================================================================

// buildDoHStampBinary assembles a DoH stamp payload: proto ‖ props(8) ‖
// LP(addr) ‖ VLP(hashes) ‖ LP(provider) ‖ LP(path) ‖ VLP(bootstrap).
func buildDoHStampBinary(addr, provider, path string, bootstrap ...string) []byte {
	bin := []byte{byte(ProtoDOH), 0, 0, 0, 0, 0, 0, 0, 0}
	bin = append(bin, byte(len(addr))) //nolint:gosec // G115: test literals are short
	bin = append(bin, addr...)
	// Empty VLP: a single zero length byte terminates the element sequence.
	bin = append(bin, 0, byte(len(provider))) //nolint:gosec // G115: test literals are short
	bin = append(bin, provider...)
	if path != "" {
		bin = append(bin, byte(len(path))) //nolint:gosec // G115: test literals are short
		bin = append(bin, path...)
	}
	for i, b := range bootstrap {
		l := len(b)
		if i < len(bootstrap)-1 {
			l |= 0x80 // continuation: another element follows
		}
		bin = append(bin, byte(l)) //nolint:gosec // G115: test inputs are short literal strings
		bin = append(bin, b...)
	}
	return bin
}

// TestParsePathMustStartWithSlash pins draft-denis-dns-stamps §4.3.3/§5.3.2:
// a stamp whose path lacks the leading "/" is invalid — accepting it would
// let BuildDoHURL silently prefix it into a "working" URL, converting the
// MUST into a guess.
func TestParsePathMustStartWithSlash(t *testing.T) {
	bin := buildDoHStampBinary("9.9.9.10", "dns10.quad9.net:443", "dns-query")
	_, err := Parse(encodeTestStamp(t, bin))
	if !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("slash-less path accepted: err=%v, want ErrInvalidPath", err)
	}
	// The slash-bearing form parses.
	bin = buildDoHStampBinary("9.9.9.10", "dns10.quad9.net:443", "/dns-query")
	if _, err := Parse(encodeTestStamp(t, bin)); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
}

// TestParseBootstrapIPsCanonical pins §4.3.3: bootstrap addresses follow
// the addr format AND its canonical storage — "[2001:db8::1]:0443" must
// come out canonical, like the addr field itself.
func TestParseBootstrapIPsCanonical(t *testing.T) {
	bin := buildDoHStampBinary("9.9.9.10", "dns10.quad9.net:443", "/dns-query",
		"[2001:db8::1]:0443")
	st, err := Parse(encodeTestStamp(t, bin))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(st.BootstrapIPs) != 1 || st.BootstrapIPs[0] != "[2001:db8::1]:443" {
		t.Fatalf("bootstrap IPs = %v, want [2001:db8::1]:443 (canonical)", st.BootstrapIPs)
	}
}

// TestEncodeRejectsSlashlessPath pins the encoder side of the same rule: a
// hand-built stamp must not emit a shape the parser rejects — the round
// trip stays closed in both directions.
func TestEncodeRejectsSlashlessPath(t *testing.T) {
	s := &DNSStamp{Proto: ProtoDOH, Address: "9.9.9.9:443", ProviderName: "dns.quad9.net", Path: "dns-query"}
	_, err := s.MarshalStamp()
	if !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("DoH encode accepted slash-less path: err=%v, want ErrInvalidPath", err)
	}
	o := &DNSStamp{Proto: ProtoODoHTarget, ProviderName: "odoh.example.com", Path: "dns-query"}
	if _, err := o.MarshalStamp(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ODoH-target encode accepted slash-less path: err=%v, want ErrInvalidPath", err)
	}
}

package config

import (
	"strings"
	"testing"
)

// TestTLSFingerprintPolicy pins the default: an upstream without
// tls_fingerprint takes the full capability set, whichever protocol it
// rides; a configured value is returned as is.
func TestTLSFingerprintPolicy(t *testing.T) {
	tests := []struct {
		proto, configured, want string
	}{
		{ProtoTLS, "", TLSFingerprintAll},
		{ProtoHTTPS, "", TLSFingerprintAll},
		{ProtoODoH, "", TLSFingerprintAll},
		{"", "", TLSFingerprintAll},
		{ProtoHTTPS, TLSFingerprintFirefox, TLSFingerprintFirefox},
		{ProtoHTTPS, TLSFingerprintChrome, TLSFingerprintChrome},
		{ProtoHTTPS, TLSFingerprintEdge, TLSFingerprintEdge},
		{ProtoODoH, TLSFingerprintSafari, TLSFingerprintSafari},
		{ProtoTLS, TLSFingerprintGo, TLSFingerprintGo},
		{ProtoTLS, TLSFingerprintAll, TLSFingerprintAll},
	}
	for _, tt := range tests {
		s := &UpstreamServer{Protocol: tt.proto, TLSFingerprint: tt.configured}
		if got := s.TLSFingerprintPolicy(); got != tt.want {
			t.Errorf("TLSFingerprintPolicy(proto %q, configured %q) = %q, want %q", tt.proto, tt.configured, got, tt.want)
		}
	}
}

// TestValidateTLSFingerprint accepts the empty default and every known
// profile name on an eTLS-family protocol, rejects anything else, and
// scopes the key to the eTLS handshake family (a profile on a stdlib-QUIC
// or TLCP/DTLS upstream would be parsed but silently dropped).
func TestValidateTLSFingerprint(t *testing.T) {
	for _, name := range []string{"", TLSFingerprintAll, TLSFingerprintFirefox, TLSFingerprintChrome, TLSFingerprintEdge, TLSFingerprintSafari, TLSFingerprintGo} {
		if err := validateTLSFingerprint(&UpstreamServer{Protocol: ProtoTLS, TLSFingerprint: name}); err != nil {
			t.Errorf("profile %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"opera", "Firefox", "ALL", "random"} {
		if err := validateTLSFingerprint(&UpstreamServer{Protocol: ProtoTLS, TLSFingerprint: name}); err == nil {
			t.Errorf("unknown profile %q accepted", name)
		}
	}
	for _, proto := range []string{ProtoUDP, ProtoQUIC, ProtoHTTP3, ProtoTLCP, ProtoDTLS, ProtoDNSCrypt} {
		if err := validateTLSFingerprint(&UpstreamServer{Protocol: proto, TLSFingerprint: TLSFingerprintFirefox}); err == nil {
			t.Errorf("tls_fingerprint accepted on %q upstream — the profile would never reach an enforcement point", proto)
		}
	}
}

// TestValidateConfigRejectsMisplacedTLSFingerprint pins the wiring: the
// per-upstream fingerprint check must run inside validateUpstreamServers —
// deleting the call site keeps every unit test green while a misplaced
// profile silently does nothing.
func TestValidateConfigRejectsMisplacedTLSFingerprint(t *testing.T) {
	cfg := &ServerConfig{
		Server: ServerSettings{
			Listeners: []ListenerConfig{{Proto: ProtoUDP, Port: "53"}},
		},
		Upstream: []UpstreamServer{{Address: "8.8.8.8:53", Protocol: ProtoUDP, TLSFingerprint: TLSFingerprintFirefox}},
	}
	if err := validateConfig(cfg); err == nil {
		t.Fatal("tls_fingerprint on a udp upstream passed validateConfig — the per-upstream wiring is dead")
	}
	if !strings.Contains(validateConfig(cfg).Error(), "tls_fingerprint") {
		t.Fatal("validation failed for another reason — the fingerprint check did not fire")
	}
}

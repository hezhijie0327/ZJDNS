package config

import "testing"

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
// profile name, and rejects anything else.
func TestValidateTLSFingerprint(t *testing.T) {
	for _, name := range []string{"", TLSFingerprintAll, TLSFingerprintFirefox, TLSFingerprintChrome, TLSFingerprintEdge, TLSFingerprintSafari, TLSFingerprintGo} {
		if err := validateTLSFingerprint(&UpstreamServer{TLSFingerprint: name}); err != nil {
			t.Errorf("profile %q rejected: %v", name, err)
		}
	}
	for _, name := range []string{"opera", "Firefox", "ALL", "random"} {
		if err := validateTLSFingerprint(&UpstreamServer{TLSFingerprint: name}); err == nil {
			t.Errorf("unknown profile %q accepted", name)
		}
	}
}

package config

import "testing"

// TestValidateJSONUpstream pins the JSON API upstream line's config rules:
// proto `json` takes an https URL plus server_name (the eTLS DoH client
// stack), accepts a ClientHello fingerprint (the eTLS hello), and rejects a
// non-https address.
func TestValidateJSONUpstream(t *testing.T) {
	tests := []struct {
		name string
		srv  UpstreamServer
		ok   bool
	}{
		{"https URL", UpstreamServer{Address: "https://dns.google/resolve", Protocol: ProtoJSON, ServerName: "dns.google"}, true},
		{"with fingerprint", UpstreamServer{Address: "https://cloudflare-dns.com/dns-query", Protocol: ProtoJSON, ServerName: "cloudflare-dns.com", TLSFingerprint: TLSFingerprintFirefox}, true},
		{"plain http URL", UpstreamServer{Address: "http://dns.google/resolve", Protocol: ProtoJSON, ServerName: "dns.google"}, false},
		{"host:port address", UpstreamServer{Address: "dns.google:443", Protocol: ProtoJSON, ServerName: "dns.google"}, false},
		{"missing server_name", UpstreamServer{Address: "https://dns.google/resolve", Protocol: ProtoJSON}, false},
	}
	for _, tc := range tests {
		cfg := NewDefaultServerConfig()
		cfg.Upstream = []UpstreamServer{tc.srv}
		err := validateUpstreamServers(cfg, map[string]bool{})
		if (err == nil) != tc.ok {
			t.Errorf("%s: validate = %v, want ok=%t", tc.name, err, tc.ok)
		}
	}
}

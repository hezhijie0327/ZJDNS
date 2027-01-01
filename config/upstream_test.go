package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUpstreamServerEnforcesDNSSEC pins the wire contract of the knob: an
// absent key takes the protocol default (recursive fails closed — RFC 4035
// §5.5 — forwarding serves unvalidated), the explicit values win, and an
// absent key does not marshal back out.
func TestUpstreamServerEnforcesDNSSEC(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    bool
		marshal string
	}{
		{"recursive without the key", `{"proto":"recursive"}`, true, `{"proto":"recursive"}`},
		{"recursive with the key false", `{"proto":"recursive","dnssec_enforce":false}`, false, `{"proto":"recursive","dnssec_enforce":false}`},
		{"recursive with the key true", `{"proto":"recursive","dnssec_enforce":true}`, true, `{"proto":"recursive","dnssec_enforce":true}`},
		{"forwarding without the key", `{"address":"10.0.0.1:53","proto":"udp"}`, false, `{"address":"10.0.0.1:53","proto":"udp"}`},
		{"forwarding with the key true", `{"address":"10.0.0.1:53","proto":"udp","dnssec_enforce":true}`, true, `{"address":"10.0.0.1:53","proto":"udp","dnssec_enforce":true}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got UpstreamServer
			if err := json.Unmarshal([]byte(tt.in), &got); err != nil {
				t.Fatalf("unmarshal %s: %v", tt.in, err)
			}
			if got.EnforcesDNSSEC() != tt.want {
				t.Fatalf("EnforcesDNSSEC() = %v, want %v", got.EnforcesDNSSEC(), tt.want)
			}
			back, err := json.Marshal(&got)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(back) != tt.marshal {
				t.Fatalf("marshalled %s, want %s", back, tt.marshal)
			}
		})
	}
}

// TestValidateConfig_JSONLineSecureGates: json3/json-tlcp are TLS-family
// transports — the RFC 8310 §5 skip_tls_verify gate and the encrypted-
// transport server_name requirement must fire for them like for every other
// secure protocol.  Descriptor-table regression pin: the two lines exist in
// validProtocols but had no ProtocolDescriptor, so IsSecureProtocol read
// false and both gates skipped them.
func TestValidateConfig_JSONLineSecureGates(t *testing.T) {
	const body = `{"server":{"listeners":[{"proto":"udp","port":"53535"}],"certificate":{"domain":"zjdns-test.local","tls":{"self_signed":true}}},"upstreams":[%s]}`
	for _, tc := range []struct{ name, upstream, wantErr string }{
		{"json3 skip under strict", `{"address":"https://dns.google/resolve","proto":"json3","server_name":"dns.google","skip_tls_verify":true}`, `skip_tls_verify requires privacy_profile="opportunistic"`},
		{"json-tlcp skip under strict", `{"address":"https://dns.example/dns-query","proto":"json-tlcp","server_name":"dns.example","skip_tls_verify":true}`, `skip_tls_verify requires privacy_profile="opportunistic"`},
		{"json3 needs server_name", `{"address":"https://203.0.113.9:443/resolve","proto":"json3"}`, `requires server_name`},
		{"json-tlcp needs server_name", `{"address":"https://203.0.113.9:443/dns-query","proto":"json-tlcp"}`, `requires server_name`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, fmt.Appendf(nil, body, tc.upstream), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(path)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestValidateUpstreamAcceptsEveryDescriptorTransport pins the single
// vocabulary: the upstream protocol check must accept exactly the
// TransportProtocols() set.  validProtocols was a hand-built literal map —
// a transport added only to the descriptor table was rejected here (the
// json3/json-tlcp incident shape).  The probe relies on the protocol check
// running FIRST: a valid name must surface a NON-protocol error (address
// checks next), a bogus name the protocol error.
func TestValidateUpstreamAcceptsEveryDescriptorTransport(t *testing.T) {
	for _, p := range TransportProtocols() {
		cfg := NewDefaultServerConfig()
		cfg.Upstream = []UpstreamServer{{Address: "", Protocol: p.Name}}
		err := validateUpstreamServers(cfg, map[string]bool{})
		if err != nil && strings.Contains(err.Error(), "protocol invalid") {
			t.Errorf("%s: descriptor transport rejected by the upstream protocol check: %v", p.Name, err)
		}
	}
	if err := func() error {
		cfg := NewDefaultServerConfig()
		cfg.Upstream = []UpstreamServer{{Address: "", Protocol: "no-such-transport"}}
		return validateUpstreamServers(cfg, map[string]bool{})
	}(); err == nil || !strings.Contains(err.Error(), "protocol invalid") {
		t.Fatalf("bogus protocol err = %v, want the protocol-invalid rejection", err)
	}
}

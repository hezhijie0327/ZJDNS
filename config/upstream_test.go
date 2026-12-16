package config

import (
	"encoding/json"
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

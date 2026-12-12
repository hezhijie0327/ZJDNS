package config

import "testing"

// TestDDRAlpnTable pins the RFC 9461 §4.1 ALPN registry mapping: only the
// transports a standard client can actually reach advertise an ALPN.  "dot"
// means DoT over TCP (RFC 7858) — a UDP-only DTLS/DTLCP endpoint or a
// standalone TLCP port advertising it would attract clients that cannot
// connect (the DIVERGENT the RFC 9461 pass caught).
func TestDDRAlpnTable(t *testing.T) {
	cases := map[string][]string{
		ProtoUDP:      nil, // the demux port gets its ALPNs from co-hosted descriptors
		ProtoTLS:      {"dot"},
		ProtoHTTPS:    {"h2"},
		ProtoHTTP3:    {"h3"},
		ProtoHTTPTLCP: nil, // TLCP cannot serve standard h2 clients
		ProtoDTLS:     nil,
		ProtoDTLCP:    nil,
		ProtoTLCP:     nil,
	}
	for proto, want := range cases {
		d, ok := Protocol(proto)
		if !ok {
			t.Fatalf("descriptor %s missing", proto)
		}
		got := d.DDRAlpn
		if len(got) != len(want) {
			t.Fatalf("%s DDRAlpn = %v, want %v", proto, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s DDRAlpn = %v, want %v", proto, got, want)
			}
		}
	}
}

package tls

import "testing"

// TestServerShufflesServerHelloExtensions pins the server-side fingerprint
// knob on the production base config: every DoT/DoH handshake sends its
// ServerHello extensions in a fresh order, so no stable JA3S names this
// resolver (RFC 8446 §4.2 — ServerHello extensions may appear in any order).
func TestServerShufflesServerHelloExtensions(t *testing.T) {
	if !newRFC8998Server(t).baseTLSConfig.ShuffleExtensions {
		t.Fatal("baseTLSConfig must shuffle ServerHello extensions")
	}
}

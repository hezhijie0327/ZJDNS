package transport_test

// Stack-level lifecycle tests: construction resolves every registered line
// (the blank imports below mount the line packages into this test binary).

import (
	"testing"
	"zjdns/config"
	"zjdns/server/transport"

	_ "zjdns/server/transport/dnscrypt"
	_ "zjdns/server/transport/odoh"
	_ "zjdns/server/transport/plain"
	_ "zjdns/server/transport/tlcp"
	_ "zjdns/server/transport/tls"
)

// TestNew pins the registry contract: a constructed Stack resolves every
// registered line.
func TestNew(t *testing.T) {
	c := transport.NewStack()
	defer c.Close()
	if c == nil {
		t.Fatal("NewStack returned nil")
	}
	lines := transport.StackLines(c)
	if len(lines) != 15 {
		t.Errorf("lines built = %d, want 15 registered lines (the network lines — recursive is a resolver mode, not a line)", len(lines))
	}
	for _, name := range []string{config.ProtoUDP, config.ProtoTLS, config.ProtoODOHTLCP} {
		if lines[name] == nil {
			t.Errorf("line %s missing", name)
		}
	}
}

// TestClose_Double pins Close idempotence: the pooled resources tolerate a
// second close (the shutdown sweep closes listeners twice by design).
func TestClose_Double(t *testing.T) {
	c := transport.NewStack()
	c.Close()
	c.Close()
}

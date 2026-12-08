package transport

import (
	"context"
	"errors"
	"testing"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func TestNew(t *testing.T) {
	c := NewStack()
	if c == nil {
		t.Fatal("New returned nil")
	}
	if len(c.lines) != 16 {
		t.Errorf("lines built = %d, want 16 registered lines", len(c.lines))
	}
	for _, name := range []string{config.ProtoUDP, config.ProtoTLS, config.ProtoODOHTLCP, config.ProtoRecursive} {
		if c.lines[name] == nil {
			t.Errorf("line %s missing", name)
		}
	}
	c.Close()
}

func TestClose_Double(t *testing.T) {
	c := NewStack()
	c.Close()
	c.Close()
}

func TestResult(t *testing.T) {
	r := &Result{
		Server:   "8.8.8.8",
		Protocol: "UDP",
	}
	if r.Server != "8.8.8.8" {
		t.Errorf("Server = %q, want 8.8.8.8", r.Server)
	}
}

func TestNeedsTCPFallback_Truncated(t *testing.T) {
	c := NewStack()
	defer c.Close()
	r := &Result{
		Response: new(dns.Msg),
		Protocol: config.ProtoUDP,
	}
	r.Response.Response = true
	r.Response.Truncated = true
	if !needsTCPFallback(r, config.ProtoUDP) {
		t.Error("truncated UDP response should trigger TCP fallback")
	}
}

func TestNeedsTCPFallback_Error(t *testing.T) {
	c := NewStack()
	defer c.Close()
	r := &Result{
		Protocol: config.ProtoUDP,
		Error:    errors.New("udp timeout"),
	}
	if !needsTCPFallback(r, config.ProtoUDP) {
		t.Error("UDP error should trigger TCP fallback")
	}
}

func TestNeedsTCPFallback_NoFallbackForTCP(t *testing.T) {
	c := NewStack()
	defer c.Close()
	r := &Result{
		Response: new(dns.Msg),
		Protocol: config.ProtoTCP,
	}
	r.Response.Response = true
	r.Response.Truncated = true
	if needsTCPFallback(r, config.ProtoTCP) {
		t.Error("truncated TCP response should NOT trigger another fallback")
	}
}

func TestNeedsTCPFallback_Success(t *testing.T) {
	c := NewStack()
	defer c.Close()
	r := &Result{
		Response: new(dns.Msg),
		Protocol: config.ProtoUDP,
	}
	r.Response.Response = true
	if needsTCPFallback(r, config.ProtoUDP) {
		t.Error("clean UDP response should NOT trigger fallback")
	}
}

// TestExecuteSecureQuery_FallbackKeepsRootCause pins the cross-protocol
// fallback's error: when DTLS fails and the TLS fallback fails too, the DTLS
// failure stays in the result.  Returning only the fallback's error hid a
// nine-second DTLS stall behind "connection refused" for two loadtest rounds.
func TestExecuteSecureQuery_FallbackKeepsRootCause(t *testing.T) {
	c := NewStack()
	defer c.Close()
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	// An unparseable address fails both transports at once — no dial timeout.
	server := &config.UpstreamServer{Address: "not an address", Protocol: config.ProtoDTLS}

	result := c.execute(context.Background(), msg, server)
	var joined interface{ Unwrap() []error }
	if !errors.As(result.Error, &joined) || len(joined.Unwrap()) != 2 {
		t.Fatalf("error = %v, want the DTLS failure joined with the fallback's", result.Error)
	}
}

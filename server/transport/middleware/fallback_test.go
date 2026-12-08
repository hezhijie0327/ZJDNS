package middleware

import (
	"context"
	"errors"
	"testing"
	"zjdns/config"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// TestFallbackWhen_Truncated pins the datagram policy: a truncated UDP
// response must trigger the TCP fallback, a clean one must not, and a
// caller-side cancellation must never fire it.
func TestFallbackWhen_Truncated(t *testing.T) {
	trunc := &transport.Response{Msg: &dns.Msg{Truncated: true}}
	if !FallbackWhenErrorOrTruncated(trunc) {
		t.Error("truncated UDP response should trigger TCP fallback")
	}
	clean := &transport.Response{Msg: new(dns.Msg)}
	if FallbackWhenErrorOrTruncated(clean) {
		t.Error("clean UDP response should NOT trigger fallback")
	}
	canceled := &transport.Response{Error: context.Canceled}
	if FallbackWhenError(canceled) {
		t.Error("caller-side cancellation should NOT trigger fallback")
	}
	if !FallbackWhenError(&transport.Response{Error: errors.New("udp timeout")}) {
		t.Error("UDP error should trigger TCP fallback")
	}
}

// TestFallback_KeepsRootCause pins the cross-line fallback's error: when
// DTLS fails and the TLS fallback fails too, the DTLS failure stays in the
// result.  Returning only the fallback's error hid a nine-second DTLS stall
// behind "connection refused" for two loadtest rounds.
func TestFallback_KeepsRootCause(t *testing.T) {
	root := errors.New("dtls stall")
	primary := transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
		return &transport.Response{Protocol: config.ProtoDTLS, Error: root}, root
	})
	fbErr := errors.New("connection refused")
	fallback := transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
		return &transport.Response{Protocol: config.ProtoTLS, Error: fbErr}, fbErr
	})
	spec := FallbackSpec{To: config.ProtoTLS, When: FallbackWhenError, FreshCtx: true, Label: "tls fallback failed", Timeout: 1}
	m := Fallback(&spec, fallback)(primary)
	_, err := m.Exchange(context.Background(), &transport.Query{Msg: new(dns.Msg), Server: &config.UpstreamServer{Protocol: config.ProtoDTLS}})
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) || len(joined.Unwrap()) != 2 {
		t.Fatalf("error = %v, want the DTLS failure joined with the fallback's", err)
	}
	if !errors.Is(err, root) {
		t.Fatalf("error = %v, want the DTLS root cause preserved", err)
	}
}

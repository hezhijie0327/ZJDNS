package middleware

import (
	"context"
	"errors"
	"testing"
	"time"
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

// TestFallback_UDPBlackholeStillRescues pins the udp spec's FreshCtx: the
// pooled UDP attempt may consume the whole budget by design (a blackhole
// upstream waits out the caller's deadline for a late response), so the
// TCP rescue must run on its own budget — an inherited expired deadline
// would fail it before the first select.
func TestFallback_UDPBlackholeStillRescues(t *testing.T) {
	primary := transport.TransportFunc(func(ctx context.Context, _ *transport.Query) (*transport.Response, error) {
		<-ctx.Done() // the blackhole: the UDP attempt exhausts the caller deadline
		return &transport.Response{Protocol: config.ProtoUDP, Error: ctx.Err()}, ctx.Err()
	})
	var tcpRan bool
	fallback := transport.TransportFunc(func(ctx context.Context, _ *transport.Query) (*transport.Response, error) {
		// Mirror the pooled TCP path's first select: an expired inherited
		// deadline fails here before any exchange work.
		if err := ctx.Err(); err != nil {
			return &transport.Response{Protocol: config.ProtoTCP, Error: err}, err
		}
		tcpRan = true
		return &transport.Response{Protocol: config.ProtoTCP, Msg: new(dns.Msg)}, nil
	})
	spec, ok := fallbackSpecs[config.ProtoUDP]
	if !ok {
		t.Fatal("no udp fallback spec")
	}
	if !spec.FreshCtx {
		t.Fatal("the udp spec lost FreshCtx — the blackhole rescue is dead (the DNSCrypt spec has it for the identical primary behavior)")
	}
	specCopy := *spec
	specCopy.Timeout = 50 * time.Millisecond
	m := Fallback(&specCopy, fallback)(primary)
	queryCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	resp, err := m.Exchange(queryCtx, &transport.Query{Msg: new(dns.Msg), Server: &config.UpstreamServer{Protocol: config.ProtoUDP}})
	if err != nil {
		t.Fatalf("exchange = %v, want the TCP rescue to answer", err)
	}
	if !tcpRan || resp.Msg == nil {
		t.Fatal("TCP rescue did not run on its own budget")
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

// The FreshCtx rescue detaches from the caller's DEADLINE (a blackholed
// primary may consume it), never from caller CANCELLATION: when another
// upstream wins the hedged fan-out or the server shuts down, the losing
// upstream's in-flight fallback must stop instead of dialing for its full
// budget.  WithoutCancel severed that chain for every FreshCtx spec.
func TestFallback_FreshCtxHonorsCancellation(t *testing.T) {
	primary := transport.TransportFunc(func(_ context.Context, _ *transport.Query) (*transport.Response, error) {
		err := errors.New("udp timeout")
		return &transport.Response{Protocol: config.ProtoUDP, Error: err}, err
	})
	fbStarted := make(chan struct{})
	fbDone := make(chan error, 1)
	fallback := transport.TransportFunc(func(ctx context.Context, _ *transport.Query) (*transport.Response, error) {
		close(fbStarted)
		<-ctx.Done()
		fbDone <- ctx.Err()
		return &transport.Response{Protocol: config.ProtoTCP, Error: ctx.Err()}, ctx.Err()
	})
	spec := FallbackSpec{To: config.ProtoTCP, When: FallbackWhenError, FreshCtx: true, Timeout: 400 * time.Millisecond}
	m := Fallback(&spec, fallback)(primary)
	queryCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-fbStarted
		cancel()
	}()
	start := time.Now()
	_, err := m.Exchange(queryCtx, &transport.Query{Msg: new(dns.Msg), Server: &config.UpstreamServer{Protocol: config.ProtoUDP}})
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("fallback ran %v after the caller cancelled (budget 400ms) — the FreshCtx context severed the cancel chain", elapsed)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("exchange error = %v, want the fallback aborted by the caller cancellation", err)
	}
	if fbErr := <-fbDone; !errors.Is(fbErr, context.Canceled) {
		t.Fatalf("fallback ctx error = %v, want context.Canceled", fbErr)
	}
}

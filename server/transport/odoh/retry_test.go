package odoh

import (
	"context"
	"net"
	"net/url"
	"syscall"
	"testing"
)

// timeoutNetError is a net.Error whose Timeout reports true with no
// context error underneath — the server-side timeout shape.
type timeoutNetError struct{}

var _ net.Error = (*timeoutNetError)(nil)

func (*timeoutNetError) Error() string   { return "i/o timeout" }
func (*timeoutNetError) Timeout() bool   { return true }
func (*timeoutNetError) Temporary() bool { return true }

// TestShouldRetryHTTPCallerBudgets: a caller-side deadline or cancellation
// is not a transport failure — retrying it re-seals, tears down the pooled
// transport, and fails instantly on the same dead context.  The *url.Error
// wrapper delegates Timeout() to the wrapped context error, which reports
// true, so the deadline used to classify as retryable.
func TestShouldRetryHTTPCallerBudgets(t *testing.T) {
	deadline := &url.Error{Op: "POST", URL: "https://target.example/dns-query", Err: context.DeadlineExceeded}
	cancelled := &url.Error{Op: "POST", URL: "https://target.example/dns-query", Err: context.Canceled}
	if ShouldRetryHTTP(deadline) {
		t.Fatalf("caller deadline classified retryable")
	}
	if ShouldRetryHTTP(cancelled) {
		t.Fatalf("caller cancellation classified retryable")
	}
	// A genuine server read timeout stays retryable — the distinction is
	// caller-side budgets, not the Timeout predicate itself.
	serverTimeout := &url.Error{Op: "POST", URL: "https://target.example/dns-query", Err: &timeoutNetError{}}
	if !ShouldRetryHTTP(serverTimeout) {
		t.Fatalf("server timeout classified non-retryable")
	}
	if !ShouldRetryHTTP(syscall.ECONNRESET) {
		t.Fatalf("ECONNRESET classified non-retryable")
	}
}

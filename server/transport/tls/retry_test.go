package tls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"syscall"
	"testing"
	"time"
	"zjdns/config"
	ztransport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// seededClient is a test Client whose transport cache holds the sentinel;
// no network is dialed — the exchange attempt is injected.
func seededClient(t *testing.T, key string, sentinel *http.Client) (*Client, *dohEndpoint) {
	t.Helper()
	c := New(nil, nil, nil, nil, nil, nil, nil, nil, time.Second)
	c.dohTransports.Set(key, sentinel)
	return c, &dohEndpoint{key: key}
}

// TestDoHTTPSWithRetryDecodeFailureKeepsTransport: a decode-class failure
// (parse, HTTP status, media type) is not a transport failure — the pooled
// client must survive it, or one hostile captive portal answering 200 with
// HTML turns every query into a fresh eTLS handshake.
func TestDoHTTPSWithRetryDecodeFailureKeepsTransport(t *testing.T) {
	sentinel := &http.Client{}
	c, ep := seededClient(t, "decode", sentinel)
	attempts := 0
	_, _ = c.doHTTPSWithRetry(context.Background(), &config.UpstreamServer{}, ep,
		func(*http.Client) (*dns.Msg, error) {
			attempts++
			return nil, fmt.Errorf("parse response: %w", errors.New("invalid character"))
		})
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (decode-class failures never retry)", attempts)
	}
	if got, _ := c.dohTransports.Get("decode"); got != sentinel {
		t.Fatalf("pooled transport evicted on a decode-class failure")
	}
}

// TestDoHTTPSWithRetryCallerDeadlineStops: the caller's expired budget is
// not retried — a *url.Error wrapping context.DeadlineExceeded reports
// Timeout() true, and the loop used to burn its remaining attempts failing
// instantly on the same dead context.
func TestDoHTTPSWithRetryCallerDeadlineStops(t *testing.T) {
	sentinel := &http.Client{}
	c, ep := seededClient(t, "deadline", sentinel)
	attempts := 0
	_, _ = c.doHTTPSWithRetry(context.Background(), &config.UpstreamServer{}, ep,
		func(*http.Client) (*dns.Msg, error) {
			attempts++
			return nil, &url.Error{Op: "POST", URL: "https://t.example/dns-query", Err: context.DeadlineExceeded}
		})
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (caller-side deadline never retries)", attempts)
	}
}

// TestDoHTTPSWithRetryJoinsDistinctAttemptErrors pins the retry-error
// discipline: after a retried exchange fails every attempt, the returned
// error carries each attempt's cause via errors.Join — the first attempt's
// transport failure (the 0-RTT rejection) must not be overwritten by the
// retry's own (the follow-up dial failure).
func TestDoHTTPSWithRetryJoinsDistinctAttemptErrors(t *testing.T) {
	first := fmt.Errorf("first attempt: %w", syscall.ECONNRESET) // retryable
	second := fmt.Errorf("retry: %w", syscall.ECONNREFUSED)      // also retryable
	sentinel := &http.Client{}
	c, ep := seededClient(t, "join2", sentinel)
	// The retry loop rebuilds a client for the endpoint — a real base
	// client and a parsed URL are required for the rebuilt path.
	c.Close()
	c = clientFor(&ztransport.Deps{})
	t.Cleanup(c.Close)
	c.dohTransports.Set(ep.key, sentinel)
	// The retry loop rebuilds a client from the endpoint: a parsed URL and
	// a clonable TLS config are both required.
	ep.url = &url.URL{Scheme: "https", Host: "t.example"}
	ep.eTLSCfg = &eTLS.Config{}
	// The cache returns the sentinel on the first attempt; the eviction
	// (retry path) removes it, and createDOHClient then builds a fresh one.
	// Both attempts fail through the injected attempt func: first with
	// `first`, afterwards with `second`.
	calls := 0
	_, got := c.doHTTPSWithRetry(context.Background(), &config.UpstreamServer{}, ep,
		func(*http.Client) (*dns.Msg, error) {
			calls++
			if calls == 1 {
				return nil, first
			}
			return nil, second
		})
	if calls < 2 {
		t.Fatalf("attempts = %d, want >= 2 (the first failure is retryable)", calls)
	}
	if !errors.Is(got, first) || !errors.Is(got, second) {
		t.Fatalf("returned error lost an attempt's cause: %v (want both %v and %v)", got, first, second)
	}
}

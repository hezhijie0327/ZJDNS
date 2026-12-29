package tls

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"
	"zjdns/config"

	"codeberg.org/miekg/dns"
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

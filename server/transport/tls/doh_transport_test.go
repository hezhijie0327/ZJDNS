// RF-7: the production DoH base transport carries explicit per-stage
// budgets — a hung upstream must fail on the transport's own header
// timeout instead of riding out the whole query budget.

package tls

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"zjdns/config"
	ztransport "zjdns/server/transport"

	eTLS "gitlab.com/go-extension/tls"
)

// TestDOHBaseTransportBudgets pins the four budgets on the production base
// transport (clientFor builds it; createDOHClient clones it for every DoH
// line and ODoH TLS hop).
func TestDOHBaseTransportBudgets(t *testing.T) {
	c := clientFor(&ztransport.Deps{})
	t.Cleanup(c.Close)
	tr, ok := c.dohClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("dohClient transport is %T, want *http.Transport", c.dohClient.Transport)
	}
	if tr.TLSHandshakeTimeout != config.DefaultHTTPClientHandshakeTimeout {
		t.Errorf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, config.DefaultHTTPClientHandshakeTimeout)
	}
	if tr.IdleConnTimeout != config.DefaultHTTPClientIdleTimeout {
		t.Errorf("IdleConnTimeout = %v, want %v", tr.IdleConnTimeout, config.DefaultHTTPClientIdleTimeout)
	}
	if tr.MaxConnsPerHost != config.DefaultHTTPClientMaxConnsPerHost {
		t.Errorf("MaxConnsPerHost = %d, want %d", tr.MaxConnsPerHost, config.DefaultHTTPClientMaxConnsPerHost)
	}
	if tr.ResponseHeaderTimeout != config.DefaultHTTPClientResponseHeaderTimeout {
		t.Errorf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, config.DefaultHTTPClientResponseHeaderTimeout)
	}
}

// TestDOHResponseHeaderTimeoutFires is the behavioral half: an upstream
// that accepts the request but never sends headers fails within the
// header timeout, not at the unbounded wait (the client Timeout is
// disabled so the transport field is the only bound).
func TestDOHResponseHeaderTimeoutFires(t *testing.T) {
	neverHeaders := make(chan struct{})
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-neverHeaders
	}))
	t.Cleanup(func() { close(neverHeaders); upstream.Close() })

	c := clientFor(&ztransport.Deps{})
	t.Cleanup(c.Close)

	client := c.createDOHClient(upstream.URL[len("https://"):], upstream.URL[len("https://"):], true, "", &eTLS.Config{InsecureSkipVerify: true}, "") //nolint:gosec // G402: in-process httptest stub serving a self-signed certificate
	client.Timeout = 0                                                                                                                                // isolate the transport's own header timeout

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+"/dns-query", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("hung upstream answered")
	}
	// The header timeout (10s) must fire well before the 20s watchdog; with
	// no header timeout the Do call rides out the whole watchdog.
	if elapsed >= 15*time.Second {
		t.Fatalf("request failed after %v, want the %v header timeout", elapsed, config.DefaultHTTPClientResponseHeaderTimeout)
	}
}

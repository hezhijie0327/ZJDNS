package latency

import (
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"zjdns/config"

	"github.com/quic-go/quic-go/http3"
)

// httpClientPool caches HTTP clients keyed by (port, TLS) so a probe reuses
// the transport setup instead of building one per request.  Keep-alives stay
// off on purpose: the latency probe must time a fresh TCP and TLS handshake —
// that handshake is part of the latency being measured.  HTTP/3 cannot join
// the pool: an http3.Transport keeps its QUIC connections alive and has no
// DisableKeepAlives, so caching one turns every probe after the first into a
// warm-connection timing while the TLS probes time cold handshakes — the
// HTTP/3 probe builds a throwaway transport per call (newHTTP3ProbeClient).
type httpClientPool struct {
	mu      sync.Mutex
	clients map[httpPoolKey]*http.Client
}

type httpPoolKey struct {
	port int
	tls  bool
}

func newHTTPClientPool() *httpClientPool {
	return &httpClientPool{
		clients: make(map[httpPoolKey]*http.Client),
	}
}

// get returns the cached client for the key, creating it on first use.
// It returns an error once the pool has been closed (nil map) — callers
// must treat a nil client as a failure, not as "no client".
func (p *httpClientPool) get(port int, useTLS bool) (*http.Client, error) {
	key := httpPoolKey{port: port, tls: useTLS}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.clients == nil {
		return nil, errHTTPPoolClosed
	}
	if c, ok := p.clients[key]; ok {
		return c, nil
	}

	// Never follow redirects: a probe target that redirects to another
	// host would measure the wrong endpoint and leak the probe.
	checkRedirect := func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

	tlsConfig := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // G402: latency probe pool — not security-critical
	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
		TLSClientConfig:   tlsConfig,
		DialContext:       (&net.Dialer{}).DialContext,
	}
	client := &http.Client{
		Timeout:       config.DefaultLatencyProbeTimeout,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}

	p.clients[key] = client
	return client, nil
}

// newHTTP3ProbeClient returns a throwaway client for one HTTP/3 probe.  The
// caller MUST run the returned closer (deferred) — a skipped close leaks the
// QUIC connection and its file descriptors.
func newHTTP3ProbeClient() (client *http.Client, closer func()) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // G402: latency probe pool — not security-critical
		NextProtos:         config.NextProtoDOH3,
	}
	tr := &http3.Transport{TLSClientConfig: tlsConfig}
	client = &http.Client{
		Timeout:       config.DefaultLatencyProbeTimeout,
		Transport:     tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	return client, func() { _ = tr.Close() }
}

// Close invalidates the pool: post-Close get calls build fresh clients.
// The pooled transports run DisableKeepAlives (no idle connections to
// release) and in-flight probes drain through probeWg, so closing the map
// is the whole teardown. Safe to call multiple times.
func (p *httpClientPool) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients = nil
}

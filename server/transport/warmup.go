// Proxy dialing and connection pre-warm: the shared SOCKS5 dialer cache,
// and the line-capability pre-warm fan-out.

package transport

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/proxy"

	zdnsutil "zjdns/internal/dnsutil"
	socks5 "zjdns/server/proxy/socks5"
)

// Warmer is the optional pre-warm capability: lines whose transports
// implement it pre-establish connections (or prefetch configs) before the
// first query.
type Warmer interface {
	WarmUp(ctx context.Context, server *config.UpstreamServer)
}

// proxyErrorWarned deduplicates the invalid-proxy warning: the failure is
// deliberately not cached (see proxyDialer), so without a per-address gate
// every query under a bad proxy configuration would print a Warn.
var proxyErrorWarned sync.Map // address → struct{}{}

// proxyDialer returns a cached SOCKS5 dialer for the server's proxy URL.
func (s *Stack) proxyDialer(server *config.UpstreamServer) proxy.Dialer {
	if server.Proxy == "" {
		return nil
	}

	if s.proxyDialers == nil {
		return nil
	}

	if d, ok := s.proxyDialers.Get(server.Proxy); ok {
		return d
	}

	d, err := socks5.New(server.Proxy, s.timeout)
	if err != nil {
		// Redact credentials: the URL may contain socks5://user:pass@host.
		if u, parseErr := url.Parse(server.Proxy); parseErr == nil {
			logProxyError(server.Address, fmt.Sprintf("invalid proxy %s: %v", "socks5://"+u.Host, err))
		} else {
			logProxyError(server.Address, fmt.Sprintf("invalid proxy: %v", err))
		}
		// Do NOT cache the failure: a nil dialer in the LRU would poison the
		// entry (and its OnEvict close would be skipped), blocking later
		// retries if the proxy URL is fixed.
		return nil
	}
	s.proxyDialers.Set(server.Proxy, d)
	return d
}

// logProxyError warns about an invalid proxy once per upstream address;
// subsequent failures degrade to Debug.
func logProxyError(serverAddr, msg string) {
	if _, loaded := proxyErrorWarned.LoadOrStore(serverAddr, struct{}{}); !loaded {
		log.Warnf("UPSTREAM: %s (for %s)", msg, serverAddr)
	} else {
		log.Debugf("UPSTREAM: %s (for %s)", msg, serverAddr)
	}
}

// WarmUpConnections asynchronously pre-establishes transport-level connections
// to all configured secure upstream servers.  Warm-up is a line capability:
// lines whose transports implement Warmer pre-warm themselves, the rest log
// the gap explicitly so the warm-up claim never silently no-ops.
func (s *Stack) WarmUpConnections(ctx context.Context, servers []config.UpstreamServer) {
	for i := range servers {
		if servers[i].IsRecursive() {
			continue
		}
		protocol := strings.ToLower(servers[i].Protocol)
		if !config.IsSecureProtocol(protocol) {
			continue
		}
		// Copy the element: the goroutine must own its data — a pointer into
		// the caller's backing array races with any later mutation/append of
		// that slice by the caller.
		srv := servers[i]
		s.warmWg.Go(func() {
			defer zdnsutil.HandlePanic("connection pre-warm")
			warmCtx, cancel := context.WithTimeout(ctx, s.timeout)
			defer cancel()
			s.warmUpConnection(warmCtx, &srv, protocol)
		})
	}
}

// warmUpConnection routes the pre-warm to the line's Warmer; lines without
// one (DTLS / DTLCP / TLCP / HTTP-TLCP today) log the gap explicitly so the
// warm-up claim never silently no-ops.
func (s *Stack) warmUpConnection(ctx context.Context, server *config.UpstreamServer, protocol string) {
	line, ok := s.lines[protocol]
	if !ok {
		return
	}
	if warmer, ok := line.(Warmer); ok {
		warmer.WarmUp(ctx, server)
		return
	}
	log.Debugf("UPSTREAM: no warm-up implemented for %s (%s)", server.Address, protocol)
}

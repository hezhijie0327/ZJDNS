// Package transport implements outbound DNS query execution over every
// upstream line (UDP, TCP, DoT, DoQ, DoH, DoH3, DTLS, TLCP, HTTP-TLCP,
// DTLCP, DNSCrypt, oDoH, recursive) with connection pooling and the
// defense/fallback middleware composition.  The Stack resolves each
// upstream's line through the registry — the line packages register their
// factories at init and this package never imports them.
package transport

import (
	"context"
	"errors"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/server/proxy"
	"zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	stdtls "crypto/tls"
	eTLS "gitlab.com/go-extension/tls"
)

// Result holds the outcome of a single DNS query including response, timing,
// and metadata.
type Result struct {
	Response  *dns.Msg
	Server    string
	Error     error
	Duration  time.Duration
	Protocol  string
	Validated bool
	// Verified reports a positive per-query defense verification: the UDP
	// response was accepted through the pooled collect discipline
	// (multi-read with TTL capture), or the transport is a deterministic
	// stream.  false marks a single-read UDP datagram accepted on ID match
	// alone — never a positive verification, even with an armed hopguard
	// baseline (the armed fingerprint is per-address, not per-datagram).
	Verified bool
}

// Stack composes every registered line into one query facade: registry
// dispatch, SOCKS5 proxy dialing shared by all lines, and the per-exchange
// policies (0x20 randomization, cross-line fallbacks).  One per process.
type Stack struct {
	timeout time.Duration
	lines   map[string]Transport

	// capabilities are the line packages' shared clients, exposed by their
	// factories for lifecycle fan-out (Close/ReapDeadConns/ktls).
	capabilities []any

	proxyDialers *lrumap.Map[string, proxy.Dialer]

	skipVerifyWarned sync.Map // serverName → struct{}{}, dedup SkipTLSVerify warning

	warmWg sync.WaitGroup // tracks in-flight WarmUpConnections goroutines
}

// lineOrder is the fixed factory build order.  Record layers (dnscrypt,
// tls-family, tlcp-family, plain) build before the odoh lines that consume
// their Deps wiring slots, and plain builds before nothing depends on it —
// only the odoh ordering is load-bearing.
var lineOrder = []string{
	config.ProtoDNSCrypt, config.ProtoDNSCryptTCP,
	config.ProtoDTLS, config.ProtoDTLCP,
	config.ProtoTLS, config.ProtoQUIC, config.ProtoHTTPS, config.ProtoHTTP3,
	config.ProtoTLCP, config.ProtoHTTPTLCP,
	config.ProtoODOH, config.ProtoODOH3, config.ProtoODOHTLCP,
	config.ProtoUDP, config.ProtoTCP,
	config.ProtoRecursive,
}

// NewStack creates a Stack: shared pools, session caches, and proxy dialers
// feed one Deps through every registered line factory, and the resulting
// lines resolve by protocol name.
//
// The zero-parameter constructor is intentional: all transport configuration
// comes from config.UpstreamServer at query time (per-server TLS verification,
// protocol selection, proxy).  The pools and caches created here are shared
// across all upstream servers for efficiency.
func NewStack() *Stack {
	timeout := config.DefaultDNSQueryTimeout
	sessionCache := eTLS.NewLRUClientSessionCache(config.DefaultTLSSessionCacheSize)
	quicSessionCache := stdtls.NewLRUClientSessionCache(config.DefaultTLSSessionCacheSize)
	dtlsSessions := lrumap.NewDTLSSessionStore(config.DefaultDTLSSessionCacheSize)
	tcpPool := pool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns)
	dotPool := pool.NewConnPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns)
	quicPool := pool.NewQUIC(config.DefaultMaxConns, config.DefaultMaxPoolTotalConns)

	s := &Stack{
		timeout:      timeout,
		proxyDialers: lrumap.New[string, proxy.Dialer](config.DefaultTransportMax * 2),
		// Pointer values + per-stat mutex: lrumap.Get returns a copy, so a
		// value-typed read-modify-write would lose concurrent increments.
	}

	// OnEvict runs with the map mutex held (lrumap contract) — Dialer.Close
	// is local resource cleanup (UDP relay conn close, no network I/O), so
	// it cannot block the map.
	s.proxyDialers.OnEvict = func(_ string, d proxy.Dialer) {
		if closer, ok := d.(interface{ Close() error }); ok && closer != nil {
			_ = closer.Close()
		}
	}

	deps := &Deps{
		Timeout:      timeout,
		ProxyFor:     s.proxyDialer,
		TCPPool:      tcpPool,
		DOTPool:      dotPool,
		QUICPool:     quicPool,
		TLSSessions:  sessionCache,
		QUICSessions: quicSessionCache,
		DTLSSessions: dtlsSessions,
	}
	s.lines = make(map[string]Transport, len(lineOrder))
	for _, name := range lineOrder {
		f, ok := Lookup(name)
		if !ok {
			// A gap means a line package was not imported by the wiring —
			// a build-tag or import-list regression, loud and immediate.
			panic("transport: no factory registered for line " + name)
		}
		line, err := f(deps)
		if err != nil {
			panic("transport: line " + name + " factory failed: " + err.Error())
		}
		s.lines[name] = line
	}

	s.capabilities = deps.Capabilities()

	return s
}

// SetRecursive wires the built-in recursive walker as the recursive line.
// The walker lives in server/resolver (which consumes this package), so the
// wiring injects it after the resolver exists; until then the line serves
// errors.
func (s *Stack) SetRecursive(t Transport) {
	s.lines[config.ProtoRecursive] = t
}

// SetKTLS configures kernel TLS offload for upstream DoT/DoH connections —
// every exposed line client that implements the control answers it (the
// tls-family client in practice).
func (s *Stack) SetKTLS(tx, rx bool) {
	for _, c := range s.capabilities {
		if k, ok := c.(interface{ SetKTLS(tx, rx bool) }); ok {
			k.SetKTLS(tx, rx)
		}
	}
}

// ReapDeadConns drops idle-recycled dead sockets/connections from ALL
// outbound pools (plain UDP/TCP, DoT, DTLS, DoQ, TLCP/DTLCP, DNSCrypt) so
// unused authoritative addresses do not pin memory and fds forever and do
// not keep counting against each pool's global cap.  Called periodically by
// the server.
func (s *Stack) ReapDeadConns() {
	if s == nil {
		return
	}
	for _, c := range s.capabilities {
		if r, ok := c.(interface{ ReapDead() }); ok {
			r.ReapDead()
		}
	}
}

// Close shuts down all pooled connections and transports.
func (s *Stack) Close() {
	if s == nil {
		return
	}

	s.warmWg.Wait()

	for _, c := range s.capabilities {
		if cl, ok := c.(interface{ Close() }); ok {
			cl.Close()
		}
	}

	// The dialer map is intentionally NOT nil-ed here: in-flight proxied
	// queries read s.proxyDialers from proxyDialer (warmup.go) and a nil
	// write would race those reads (same pattern as tls.Client.Close —
	// server/transport/tls/client.go). The map dies with the Stack.
	if s.proxyDialers != nil {
		// The dialers are closed by this Range.
		s.proxyDialers.Range(func(key string, d proxy.Dialer) bool {
			_ = d.(proxy.Closer).Close()
			return true
		})
	}
}

func (s *Stack) ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *Result {
	if msg == nil {
		return &Result{Error: errors.New("nil query message")}
	}
	if server == nil {
		return &Result{Error: errors.New("nil server config")}
	}

	start := time.Now()

	// Log the name actually sent.  (The 0x20 randomization now lives in the
	// caps middleware around every line — its mismatch Debug lines carry
	// the per-address case story.)
	if len(msg.Question) > 0 {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: querying %s (%s) for %s", server.Address, server.Protocol, msg.Question[0].Header().Name)
		}
	}

	result := s.execute(ctx, msg, server)

	result.Duration = time.Since(start)

	if result.Error != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: query failed for %s via %s (%s) in %v: %v", server.Address, server.Address, result.Protocol, result.Duration, result.Error)
		}
	} else if result.Response != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: success for %s via %s (%s) in %v, rcode=%s, answer=%d", server.Address, server.Address, result.Protocol, result.Duration, dns.RcodeToString[result.Response.Rcode], len(result.Response.Answer))
		}
	}

	return result
}

// Line returns the composed transport for a line name (composition hook
// for the middleware package — the root cannot import it, the cycle runs
// the other way).
func (s *Stack) Line(name string) Transport {
	return s.lines[name]
}

// WrapLine replaces a line with a wrapped version (same hook, write side).
func (s *Stack) WrapLine(name string, wrap func(Transport) Transport) {
	s.lines[name] = wrap(s.lines[name])
}

// LineNames returns every registered line name (composition iteration).
func (s *Stack) LineNames() []string {
	out := make([]string, 0, len(s.lines))
	for name := range s.lines {
		out = append(out, name)
	}
	return out
}

// Timeout returns the Stack per-exchange budget (fallback policies reuse
// it for their own attempt).
func (s *Stack) Timeout() time.Duration {
	return s.timeout
}

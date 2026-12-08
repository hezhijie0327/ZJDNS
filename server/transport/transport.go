// The outbound side of the unified exchange model: every upstream line is a
// Transport, and every cross-cutting behaviour around one — defense guards,
// cross-protocol fallbacks, case randomization — is a Middleware composed
// onto it.  The registry (registry.go) maps protocol names to transport
// factories; the wiring builds the Stack once and the dispatcher resolves
// each upstream's line through it.

package transport

import (
	"context"
	stdtls "crypto/tls"
	"net/http"
	"slices"
	"time"
	"zjdns/config"
	"zjdns/internal/lrumap"
	"zjdns/server/proxy"
	"zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// Query is one outbound exchange request.  Msg is caller-owned: transports
// pack it, middlewares may transiently rewrite it (0x20 case) but must
// restore it before returning — the fan-out callers re-send the same Msg to
// other lines.
type Query struct {
	Msg    *dns.Msg
	Server *config.UpstreamServer
}

// Response is one outbound exchange outcome.  Protocol names the line that
// actually served the query — a fallback Middleware rewrites it when the
// answer arrived over the fallback line; Verified carries the per-query
// defense verdict (positive datagram collect discipline, or the
// deterministic stream truth).
type Response struct {
	Msg      *dns.Msg
	Protocol string
	Verified bool
	Error    error
}

// Hop carries the oDoH HTTP hops — target config discovery, direct POSTs,
// relay POSTs.  Invalidate is nil when the transport keeps no connection
// pool to drop; a nil Retryable selects the shared HTTP policy.  Defined
// here so the Deps wiring slots can reference the shape without importing
// the odoh package (the odoh package aliases it).
type Hop struct {
	// NewClient returns the cached client for host (URL host:port),
	// verifying the peer as name.
	NewClient func(host, name string) *http.Client
	// Invalidate drops a client whose connections went stale so the next
	// NewClient rebuilds it; nil when the transport keeps no pool to drop.
	Invalidate func(host, name string, client *http.Client)
	// Retryable reports whether err is a transport failure worth a fresh
	// client; nil selects the shared HTTP policy (ShouldRetryHTTP).
	Retryable func(error) bool
}

// Transport performs one DNS exchange over one line.
type Transport interface {
	Exchange(ctx context.Context, q *Query) (*Response, error)
}

// Deps carries the shared resources every transport factory consumes; the
// wiring builds it once per process (mirror of the query pipeline's
// middleware.Dependencies).  Pools and caches are shared across lines on
// purpose — a DoT connection and a fallback TCP connection fight for the
// same global budget.
type Deps struct {
	// Timeout is the per-exchange budget transports apply when the caller
	// carries no tighter deadline.
	Timeout time.Duration
	// ProxyFor resolves the outbound Dialer for an upstream (nil = direct
	// dial).  Implementations cache dialers per proxy URL.
	ProxyFor func(*config.UpstreamServer) proxy.Dialer

	// TCPPool serves plain-TCP lines (and the UDP→TCP fallback); DOTPool
	// serves DoT.  QUICPool serves DoQ and DoH3.
	TCPPool  *pool.ConnPool
	DOTPool  *pool.ConnPool
	QUICPool *pool.QUIC

	// Session caches: eTLS for DoT/DoH, stdtls for QUIC lines, DTLS
	// session store for DTLS.
	TLSSessions  eTLS.ClientSessionCache
	QUICSessions stdtls.ClientSessionCache
	DTLSSessions *lrumap.DTLSSessionStore

	// —— factory wiring slots —————————————————————————————————
	// The record-layer factories populate these during Stack build; the
	// odoh factories (built later in the fixed line order) consume them.
	// Contracts: ODOHTLSHops / ODOHH3Hops hold func(*config.UpstreamServer)
	// odoh.HopBuilder; ODOHTLCPHop holds func(*config.UpstreamServer)
	// func(host, name string) *http.Client; ODOHETLSConfig holds
	// func(*config.UpstreamServer) *eTLS.Config.
	ODOHTLSHops    any
	ODOHH3Hops     any
	ODOHTLCPHop    any
	ODOHETLSConfig any

	capabilities []any
}

// Middleware composes behaviour around a Transport.  Middlewares are pure
// wrappers: they see the exchange in and out and never own per-line
// resources — pooled sockets, session caches and the like live in the
// transports behind them, built once by the factories.
type Middleware func(Transport) Transport

// TransportFunc adapts a plain function to the Transport interface — the
// test stubs and one-line middleware wrappers.
type TransportFunc func(ctx context.Context, q *Query) (*Response, error)

// Exchange implements Transport.
func (f TransportFunc) Exchange(ctx context.Context, q *Query) (*Response, error) {
	return f(ctx, q)
}

// Chain composes middlewares outermost-first: the first argument wraps
// everything that follows.
func Chain(outermost ...Middleware) Middleware {
	return func(next Transport) Transport {
		for _, o := range slices.Backward(outermost) {
			next = o(next)
		}
		return next
	}
}

// Expose registers a line package's shared client for Stack lifecycle
// fan-out (Close, ReapDeadConns, kTLS); factories call it once per client.
func (d *Deps) Expose(capability any) {
	d.capabilities = append(d.capabilities, capability)
}

// Capabilities returns everything the factories exposed.
func (d *Deps) Capabilities() []any {
	return d.capabilities
}

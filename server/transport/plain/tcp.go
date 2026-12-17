package plain

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	proxy "zjdns/server/proxy"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TCP connection-reuse classifications, one per pool key.  RFC 7766 §6.1.1
// leaves reuse and idle policy to the server, and servers differ: some never
// answer a second query on a connection.
const (
	reuseUnknown int32 = iota // unclassified: fresh connection per query, the next success probes
	reuseProbing              // a background probe is in flight: fresh connection per query
	reuseOK                   // the server answers a reused connection: pooled path
	reuseNo                   // the server ignores a second query on a connection: fresh connection per query
)

// errTCPQuestionMismatch rejects a one-shot TCP response whose question
// section does not echo the query (RFC 7766 §7) — a stale or forged segment
// must not match on ID alone.
var errTCPQuestionMismatch = errors.New("TCP response question mismatch")

// ExecuteTCP sends a DNS query over TCP to the upstream server, optionally
// routing through a SOCKS5 proxy. Uses the pipelined connection pool when
// available, falling back to a single-shot exchange.
func (c *Client) ExecuteTCP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	proxyDialer := c.getProxy(server)

	segSize := 0
	if server.HasDefense(config.DefenseSplitguard) {
		segSize = config.DefaultSplitguardMaxSegSize
		if log.IsDebug() {
			log.Debugf("UPSTREAM: splitguard active for %s", server.Address)
		}
	}

	if c.tcpPool != nil {
		poolKey := server.Address
		if server.Proxy != "" {
			poolKey = server.Address + "|" + server.Proxy
		}
		if server.HasDefense(config.DefenseSplitguard) {
			poolKey += "|split"
		}
		switch c.reuseState(poolKey).Load() {
		case reuseOK:
			return c.exchangePooled(ctx, msg, server, proxyDialer, segSize, poolKey)
		case reuseUnknown, reuseProbing:
			return c.exchangeFresh(ctx, msg, server, proxyDialer, segSize, poolKey)
		}
		// reuseNo falls through to the fresh single-shot exchange.
	}

	// Non-pooled fallback: manual dial + exchange so splitguard's segmented
	// writes keep applying (dns.Client cannot segment) and SOCKS5 routing
	// works (ExchangeContext cannot be proxied).
	return c.exchangeSegmented(ctx, msg, server.Address, proxyDialer, segSize)
}

// dialTCP dials addr over TCP, through the SOCKS5 proxy when configured.
func dialTCP(ctx context.Context, addr string, proxyDialer proxy.Dialer) (net.Conn, error) {
	if proxyDialer != nil {
		return proxyDialer.DialContext(ctx, "tcp", addr)
	}
	var d net.Dialer
	return hostresolve.Default.DialContext(ctx, "tcp", addr, &d)
}

// exchangeSegmented sends a DNS query over a fresh TCP connection (optionally
// via SOCKS5) with splitguard's optional write segmentation.
func (c *Client) exchangeSegmented(ctx context.Context, msg *dns.Msg, addr string, proxyDialer proxy.Dialer, segSize int) (*dns.Msg, error) {
	conn, err := dialTCP(ctx, addr, proxyDialer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	// socks5.DialContext clears the handshake deadline on success ("caller
	// manages I/O timeouts") — restore ctx-bound deadlines here, or a
	// stalled peer (no RST, no keepalive on the proxy path) hangs this
	// goroutine and its fd forever.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	return exchangeOnConn(ctx, conn, msg, segSize)
}

// exchangeOnConn packs and writes msg on conn (with optional splitguard
// segmentation) and reads the matching response.  The conn's I/O deadline
// follows ctx; cancelling ctx early is the caller's job (context.AfterFunc).
func exchangeOnConn(ctx context.Context, conn net.Conn, msg *dns.Msg, segSize int) (*dns.Msg, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) // _ = error: deadline advisory — best-effort IO bound
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true) // disable Nagle for splitguard small-segment writes
	}

	// Pack and write with optional TCP segmentation.  The fork-style packed
	// Msg.Data already carries the 2-byte length prefix — it IS the frame.
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	if _, err := zdnsutil.WriteTCPMsgSegmented(conn, msg.Data, segSize); err != nil {
		return nil, err
	}

	response := pool.DefaultMessage.Get()
	if _, err := response.ReadFrom(conn); err != nil {
		pool.DefaultMessage.Put(response)
		return nil, err
	}
	if err := response.Unpack(); err != nil {
		pool.DefaultMessage.Put(response)
		return nil, err
	}
	response.Data = nil
	if response.ID != msg.ID {
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("response id mismatch: expected %d, got %d", msg.ID, response.ID)
	}
	// RFC 7766 §7: verify the question echo like the pooled path
	// (tcp_conn.go readLoop) and the UDP paths — a mismatched question is a
	// misrouted or forged segment even with a matching ID.
	if !matchQuestion(response, msg) {
		pool.DefaultMessage.Put(response)
		return nil, errTCPQuestionMismatch
	}
	return response, nil
}

// reuseState returns the pool key's reuse classification — unknown for a
// first-seen key.
func (c *Client) reuseState(poolKey string) *atomic.Int32 {
	if c.tcpReuse == nil {
		// A Client built without the map keeps the pooled posture it had
		// before the classification existed.
		st := new(atomic.Int32)
		st.Store(reuseOK)
		return st
	}
	if st, ok := c.tcpReuse.Get(poolKey); ok {
		return st
	}
	st, _ := c.tcpReuse.LoadOrStore(poolKey, new(atomic.Int32))
	return st
}

// noteReuseSuccess clears the consecutive-failure strike count after a
// pooled exchange answered.
func (c *Client) noteReuseSuccess(poolKey string) {
	if c.tcpReuseStrikes == nil {
		return
	}
	if n, ok := c.tcpReuseStrikes.Get(poolKey); ok {
		n.Store(0)
	}
}

// noteReuseFailure counts one pooled-exchange failure and downgrades the
// key's reuseOK classification back to reuseUnknown once
// DefaultTCPReuseDowngradeAfter consecutive failures accumulate: the next
// fresh answer re-probes (probeReuse) and re-classifies the server, while a
// server that changed behaviour stops costing every query a pooled stall
// (the classification was one-shot — reuseOK was never revisited).
func (c *Client) noteReuseFailure(poolKey string) {
	if c.tcpReuseStrikes == nil {
		return
	}
	n, _ := c.tcpReuseStrikes.LoadOrStore(poolKey, new(atomic.Int32))
	if n.Add(1) < config.DefaultTCPReuseDowngradeAfter {
		return
	}
	n.Store(0)
	c.reuseState(poolKey).CompareAndSwap(reuseOK, reuseUnknown)
}

// exchangePooled serves msg over the RFC 7766 pipelined connection pool,
// falling back to a fresh single-shot connection when the pooled exchange
// fails.
func (c *Client) exchangePooled(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, proxyDialer proxy.Dialer, segSize int, poolKey string) (*dns.Msg, error) {
	// segSize is part of the pool key: splitguard and non-splitguard
	// queries must not share a connection, or one query's segmentation
	// setting cross-applies to the other's writes (defense degradation).
	// Worst case doubles the per-upstream pool.
	pc, acqErr := c.tcpPool.Acquire(ctx, poolKey, server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
		return dialTCP(dialCtx, addr, proxyDialer)
	})
	if acqErr == nil {
		// The framer knob is the splitguard contract (the segmented
		// write path lives in the pool conn; segSize 0 = disable).
		pc.SetSegmentation(segSize)
		response, exErr := pc.Exchange(ctx, msg)
		if exErr == nil {
			c.noteReuseSuccess(poolKey)
			return response, nil
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			// A failed pooled exchange is a strike: an expired deadline
			// (the stalled-reuse shape) or a broken connection.  Caller
			// cancellation (first-win fan-out, shutdown) is not the
			// server's fault and must not downgrade the key.
			c.noteReuseFailure(poolKey)
		}
		if pc.IsDead() {
			c.tcpPool.Remove(pc)
		}
		if log.IsDebug() {
			log.Debugf("UPSTREAM: pipelined TCP query to %s failed: %v, falling back", server.Address, exErr)
		}
		// Same gate as the UDP path: a canceled/expired context can never
		// succeed past this point, and falling through to a per-query dial
		// burns a handshake nobody waits for.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	} else if errors.Is(acqErr, connpool.ErrNoAvailableSocket) ||
		errors.Is(acqErr, connpool.ErrMaxConnsReached) ||
		errors.Is(acqErr, connpool.ErrPoolShutdown) {
		// The pool's saturation errors exist precisely to bound concurrent
		// dials — falling through to a per-query dial bypasses the caps.
		return nil, acqErr
	}
	return c.exchangeSegmented(ctx, msg, server.Address, proxyDialer, segSize)
}

// exchangeFresh serves a pool key whose reuse is unclassified: a fresh
// connection per query — the one posture correct for every server — and the
// connection that answered probes the server's reuse behaviour in the
// background (probeReuse), so later queries can take the pooled path.
func (c *Client) exchangeFresh(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, proxyDialer proxy.Dialer, segSize int, poolKey string) (*dns.Msg, error) {
	exCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	conn, err := dialTCP(exCtx, server.Address, proxyDialer)
	if err != nil {
		return nil, err
	}
	// See exchangeSegmented for the deadline contract.
	stop := context.AfterFunc(exCtx, func() { _ = conn.SetDeadline(time.Now()) })
	response, exErr := exchangeOnConn(exCtx, conn, msg, segSize)
	// A stop that reports false means the deadline func already ran: the
	// connection is no longer usable for the probe.
	handOff := stop() && exErr == nil
	cancel()
	if !handOff {
		_ = conn.Close()
		return response, exErr
	}
	_ = conn.SetDeadline(time.Time{}) // from here the probe owns the deadline
	if st := c.reuseState(poolKey); st.CompareAndSwap(reuseUnknown, reuseProbing) {
		go c.probeReuse(poolKey, st, conn, segSize) //nolint:gosec // G118: the probe must outlive the request ctx — the fan-out cancels that on the first win
	} else {
		_ = conn.Close() // a sibling's probe is already in flight
	}
	return response, nil
}

// probeReuse sends a second query on a connection that just answered one and
// classifies the pool key by whether this one is answered too.  It delays no
// client query and outlives none of them by more than
// DefaultTCPReuseProbeTimeout.  A server that ignores it would otherwise park
// every reused pooled query until the connection died (observed: the
// Cloudflare authoritative fleet keeps the connection open and never answers
// the second query — a ~2.5s tail per reused exchange).
func (c *Client) probeReuse(poolKey string, st *atomic.Int32, conn net.Conn, segSize int) {
	defer zdnsutil.HandlePanic("TCP reuse probe")
	defer func() {
		_ = conn.Close()
		// Unanswered — or the probe never ran its course.
		if st.CompareAndSwap(reuseProbing, reuseNo) {
			log.Warnf("UPSTREAM: %s ignores a second query on a tcp connection — fresh connection per query", poolKey)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), config.DefaultTCPReuseProbeTimeout)
	defer cancel()
	// A neutral query: the probe needs any framed answer, and this names
	// nothing of the client's.
	probe := dnsutil.SetQuestion(new(dns.Msg), ".", dns.TypeNS)
	probe.ID = uint16(rand.Uint32()) //nolint:gosec // G404: DNS message ID — not cryptographic
	if _, err := exchangeOnConn(ctx, conn, probe, segSize); err != nil {
		if log.IsDebug() {
			log.Debugf("UPSTREAM: tcp reuse probe failed: %v | address=%s", err, poolKey)
		}
		return
	}
	st.Store(reuseOK)
	if log.IsDebug() {
		log.Debugf("UPSTREAM: tcp reuse probe answered | address=%s", poolKey)
	}
}

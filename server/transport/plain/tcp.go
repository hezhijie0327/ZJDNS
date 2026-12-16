package plain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	proxy "zjdns/server/proxy"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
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
		// segSize is part of the pool key: splitguard and non-splitguard
		// queries must not share a connection, or one query's segmentation
		// setting cross-applies to the other's writes (defense degradation).
		// Worst case doubles the per-upstream pool.
		if server.HasDefense(config.DefenseSplitguard) {
			poolKey += "|split"
		}
		pc, acqErr := c.tcpPool.Acquire(ctx, poolKey, server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
			return dialTCP(dialCtx, addr, proxyDialer)
		})
		if acqErr == nil {
			// The framer knob is the splitguard contract (the segmented
			// write path lives in the pool conn; segSize 0 = disable).
			pc.SetSegmentation(segSize)
			response, exErr := pc.Exchange(ctx, msg)
			if exErr == nil {
				return response, nil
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

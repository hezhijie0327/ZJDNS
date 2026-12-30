package tls

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"zjdns/config"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	proxy "zjdns/server/proxy"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// ExecuteTLS performs a DNS-over-TLS query, using the pipelined connection
// pool when available.
func (c *Client) ExecuteTLS(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	key := transportKey(server.Address, server.ServerName, server.SkipTLSVerify, server.Proxy) + tlsSessionKeySuffix(server)
	proxyDialer := c.getProxy(server)

	if c.dotPool != nil {
		pc, acqErr := c.dotPool.Acquire(ctx, key, server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
			// Config built only on dial — the pool-hit path (the common
			// case) skips the per-query config Clone.
			dotConfig := c.eTLSClientConfig(server).Clone()
			dotConfig.NextProtos = config.NextProtoDOT
			return c.dialTLSConn(dialCtx, addr, dotConfig, proxyDialer)
		})
		if acqErr == nil {
			response, exErr := pc.Exchange(ctx, msg)
			if exErr == nil {
				return response, nil
			}
			if pc.IsDead() {
				c.dotPool.Remove(pc)
			}
			if log.IsDebug() {
				log.Debugf("UPSTREAM: pipelined DoT query to %s failed: %v, falling back", server.Address, exErr)
			}
		} else if errors.Is(acqErr, connpool.ErrNoAvailableSocket) ||
			errors.Is(acqErr, connpool.ErrMaxConnsReached) ||
			errors.Is(acqErr, connpool.ErrPoolShutdown) {
			// The pool's saturation errors exist precisely to bound concurrent
			// dials — falling through to a per-query dial bypasses the caps.
			return nil, acqErr
		}
	}

	// A canceled/expired context can never succeed past this point, and a
	// per-query dial on it burns a handshake nobody waits for.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	// Non-pooled fallback: manual dial + TLS + DNS exchange.
	dotConfig := c.eTLSClientConfig(server).Clone()
	dotConfig.NextProtos = config.NextProtoDOT
	return c.exchangeOverTLS(ctx, msg, server.Address, dotConfig, proxyDialer)
}

// dialTLSConn establishes a TCP connection (optionally proxied), performs a
// TLS handshake over it, and returns the resulting TLS connection.
//
// The handshake is completed explicitly before returning — deferring it to
// the first Write would deadlock once the connection enters the pool:
// newConn() starts a readLoop goroutine that reads from the same conn, and
// both the readLoop and the lazy handshake block on the underlying TCP Read,
// neither making progress.
func (c *Client) dialTLSConn(ctx context.Context, addr string, tlsConfig *eTLS.Config, proxyDialer proxy.Dialer) (net.Conn, error) {
	var tcpConn net.Conn
	var err error
	if proxyDialer != nil {
		tcpConn, err = proxyDialer.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		tcpConn, err = hostresolve.Default.DialContext(ctx, "tcp", addr, &d)
	}
	if err != nil {
		return nil, err
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
	}
	tlsConn := eTLS.Client(tcpConn, tlsConfig)
	// Complete the handshake under the caller's context before the
	// connection enters the pool (readLoop starts immediately).  When
	// ClientSessionCache has a valid session ticket, TLS 1.3 0-RTT early
	// data is not possible here because the handshake must complete before
	// readLoop starts — the first real query after the handshake still
	// benefits from the resumed session on subsequent connections.
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("handshake %s: %w", addr, err)
	}
	return tlsConn, nil
}

// exchangeOverTLS dials a TLS connection and performs a single DNS exchange.
func (c *Client) exchangeOverTLS(ctx context.Context, msg *dns.Msg, addr string, tlsConfig *eTLS.Config, proxyDialer proxy.Dialer) (*dns.Msg, error) {
	tlsConn, err := c.dialTLSConn(ctx, addr, tlsConfig, proxyDialer)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tlsConn.Close() }()
	// The dial deadline was consumed by connect (and cleared by the proxy
	// path) — restore ctx-bound deadlines so a stalled peer cannot hang
	// the exchange goroutine and its fd indefinitely.
	stop := context.AfterFunc(ctx, func() { _ = tlsConn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	}

	// Pack and write as a TCP frame — the fork-style packed Msg.Data already
	// carries the 2-byte length prefix.  WriteTo/ReadFrom require
	// dns.ResponseWriter — *eTLS.Conn does not implement it, so we use the
	// same raw frame I/O as the pool path.
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	if _, err := tlsConn.Write(msg.Data); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	// Read the response: 2-byte length prefix + payload, kept together so
	// the delivered Msg.Data is fork-style.
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(tlsConn, lenBuf); err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}
	packetLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if packetLen > dns.MaxMsgSize {
		return nil, fmt.Errorf("response too large: %d", packetLen)
	}
	buf := make([]byte, dns.MsgPrefixSize+packetLen)
	copy(buf, lenBuf)
	if _, err := io.ReadFull(tlsConn, buf[dns.MsgPrefixSize:]); err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	response := pool.DefaultMessage.Get()
	response.Data = buf
	if err := response.Unpack(); err != nil {
		pool.DefaultMessage.Put(response)
		return nil, err
	}
	response.Data = nil
	if response.ID != msg.ID {
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("response id mismatch: expected %d, got %d", msg.ID, response.ID)
	}
	return response, nil
}

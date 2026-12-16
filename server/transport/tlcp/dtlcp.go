package tlcp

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
	"gitee.com/Trisia/gotlcp/dtlcp"
)

// dialDTLCP creates a DTLCP client connection to addr using an unconnected
// UDP socket.
//
// NOTE: dtlcp.Dial requires a connected UDP socket which pion/dtls manages
// differently than gotlcp. Track gotlcp upstream for a fix to the
// connected-socket issue.
func dialDTLCP(ctx context.Context, network, addr string, cfg *dtlcp.Config) (*dtlcp.Conn, error) {
	// Pin SNI to the original hostname before the dial addr becomes a cached
	// IP (hostresolve SNI safety contract); cfg is built per query, so mutation is
	// safe.  Mirrors the DoH-over-TLCP default at http_tlcp.go.
	if cfg.ServerName == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(h) == nil {
			cfg.ServerName = h
		}
	}
	remoteAddr, err := hostresolve.Default.ResolveUDPAddr(ctx, addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", addr, err)
	}

	pconn, err := net.ListenPacket(network, ":0")
	if err != nil {
		return nil, fmt.Errorf("listen packet: %w", err)
	}

	conn := dtlcp.Client(pconn, remoteAddr, cfg)
	// Handshake bounded by a short deadline: the gotlcp server serves one
	// connection at a time (upstream limitation), so concurrent client
	// handshakes queue — a queued or racing handshake must fail fast and
	// let the caller's fallback retry, not burn the 9s query budget.
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, config.DefaultDTLSHandshakeTimeout)
	defer cancelHandshake()
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		_ = pconn.Close()
		return nil, fmt.Errorf("handshake %s: %w", addr, err)
	}
	return conn, nil
}

// ExecuteDTLCP performs a DNS-over-DTLCP query (GM/T 0128-2023).
// Uses the pipelined connection pool when available (one DTLCP connection
// multiplexes many queries), falling back to a per-query dial.
func (c *Client) ExecuteDTLCP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	proxyDialer := c.getProxy(server)

	if c.dtlcpPool != nil {
		pc, acqErr := c.dtlcpPool.Acquire(ctx, tlcpPoolKey(server), server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
			return c.dialDTLCPConn(dialCtx, addr, server, proxyDialer)
		})
		if acqErr == nil {
			response, exErr := pc.Exchange(ctx, msg)
			if exErr == nil {
				return response, nil
			}
			if pc.IsDead() {
				c.dtlcpPool.Remove(pc)
			}
			if log.IsDebug() {
				log.Debugf("UPSTREAM: pipelined DTLCP query to %s failed: %v, falling back", server.Address, exErr)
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

	// Non-pooled fallback: manual dial + DTLCP handshake + DNS exchange.
	conn, err := c.dialDTLCPConn(ctx, server.Address, server, proxyDialer)
	if err != nil {
		return nil, err
	}
	defer zdnsutil.CloseWithLog(conn, "DTLCP connection", "UPSTREAM")

	// The handshake consumed the dial deadline — restore ctx-bound
	// deadlines so a stalled server cannot hang the read (and its
	// goroutine and socket) forever.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}

	// The ZJDNS DTLCP framing (2-byte length prefix + message) is exactly
	// the fork-style Msg.Data — write the packed bytes as-is.
	if _, err := conn.Write(msg.Data); err != nil {
		return nil, fmt.Errorf("write query: %w", err)
	}

	respBuf := pool.DefaultBuffer.Get()
	defer pool.DefaultBuffer.Put(respBuf)
	// Read with the prefix reserved so FrameDTLSRecord can wrap a bare
	// record in place; a framed record (the form this client sends, and the
	// one a mirroring server answers) is accepted too.
	n, err := conn.Read(respBuf[dns.MsgPrefixSize:])
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	frame := zdnsutil.FrameDTLSRecord(respBuf, n)
	if frame == nil {
		return nil, fmt.Errorf("response too short (%d bytes)", n)
	}

	response := pool.DefaultMessage.Get()
	// Keep prefix + body together — the fork-style frame is what Unpack wants.
	response.Data = frame
	if err := response.Unpack(); err != nil {
		response.Data = nil
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("unpack response: %w", err)
	}
	response.Data = nil
	// Reject ID mismatches like the TLS/plain-TCP paths.
	if response.ID != msg.ID {
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("response id mismatch: expected %d, got %d", msg.ID, response.ID)
	}

	if log.IsDebug() {
		log.Debugf("UPSTREAM: DTLCP query to %s succeeded", server.Address)
	}
	return response, nil
}

// dialDTLCPConn dials a DTLCP connection and completes the handshake.  The
// returned connection is owned by the caller (or the pool) and must be closed.
func (c *Client) dialDTLCPConn(ctx context.Context, addr string, server *config.UpstreamServer, proxyDialer proxy.Dialer) (net.Conn, error) {
	// Address shape before the TLS config load: a malformed address must
	// fail without reading the system certificate pool.
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address %s: %w", addr, err)
	}
	serverAddr := net.JoinHostPort(host, port)

	dtlcpConfig := c.dtlcpClientConfig(server)

	if proxyDialer != nil {
		pconn, pErr := proxyDialer.ListenPacket(ctx)
		if pErr != nil {
			return nil, fmt.Errorf("proxy ListenPacket: %w", pErr)
		}
		remoteAddr, rErr := hostresolve.Default.ResolveUDPAddr(ctx, serverAddr)
		if rErr != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("resolve %s: %w", serverAddr, rErr)
		}
		conn := dtlcp.Client(pconn, remoteAddr, dtlcpConfig)
		// Same short handshake budget as the direct path: the gotlcp server
		// serves one connection at a time — concurrent handshakes queue on
		// the peer, and a queued one must fail fast instead of burning the
		// full query budget (the DTLS proxy path sets the same bound).
		hsCtx, hsCancel := context.WithTimeout(ctx, config.DefaultDTLSHandshakeTimeout)
		defer hsCancel()
		if hErr := conn.HandshakeContext(hsCtx); hErr != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("handshake %s: %w", serverAddr, hErr)
		}
		return conn, nil
	}
	return dialDTLCP(ctx, "udp", serverAddr, dtlcpConfig)
}

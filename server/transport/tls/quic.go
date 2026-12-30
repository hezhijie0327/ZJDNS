package tls

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/doq"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"
)

// isQUICConnFatal reports whether err means the QUIC connection itself is
// unusable (as opposed to a per-query timeout/cancellation/stream stall).
func isQUICConnFatal(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, quic.Err0RTTRejected) {
		return true
	}
	if _, ok := errors.AsType[*quic.StatelessResetError](err); ok {
		return true
	}
	var appErr *quic.ApplicationError
	return errors.As(err, &appErr)
}

// ExecuteQUIC performs a DNS-over-QUIC query, using the QUIC connection pool
// when available.
func (c *Client) ExecuteQUIC(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	key := server.Address
	// Identity-keyed pool/config keys: two upstreams sharing an address but
	// differing in ServerName/SkipTLSVerify must not share a pooled QUIC
	// connection or 0-RTT token store across trust boundaries.
	poolKey := transportKey(key, server.ServerName, server.SkipTLSVerify, server.Proxy) + tlsSessionKeySuffix(server)
	configKey := "doq:" + poolKey
	proxyDialer := c.getProxy(server)

	dialQUIC := func(dialCtx context.Context, _ string) (*quic.Conn, error) { // _ = poolKey (unused: we dial the real server addr)
		// Config built only on dial — the pool-hit path (the common case)
		// skips the per-query config allocation, same discipline as DoT's
		// dial closure (tls.go).
		dialTLS := c.stdTLSConfig(server).Clone()
		dialTLS.NextProtos = config.NextProtoDOQ
		timeoutCtx, cancel := context.WithTimeout(dialCtx, config.DefaultDNSQueryTimeout)
		defer cancel()

		// poolKey contains the full identity (e.g. "host:port|name|true|socks5://…");
		// the proxy path must resolve and dial the actual server address (key).
		if proxyDialer != nil {
			pconn, err := proxyDialer.ListenPacket(timeoutCtx)
			if err != nil {
				return nil, fmt.Errorf("proxy ListenPacket: %w", err)
			}
			remoteAddr, err := hostresolve.Default.ResolveUDPAddr(timeoutCtx, key)
			if err != nil {
				_ = pconn.Close()
				return nil, fmt.Errorf("resolve %s: %w", key, err)
			}
			// DialEarly, like the direct path below: the connection is
			// usable before the handshake completes, so a resumed session
			// sends its first query as 0-RTT.
			conn, err := quic.DialEarly(timeoutCtx, pconn, remoteAddr, dialTLS, c.getQUICConfig(configKey, server.SkipTLSVerify))
			if err != nil {
				// quic-go does not take ownership of a caller-provided
				// PacketConn on a failed dial — do not leak the UDP socket.
				_ = pconn.Close()
				return nil, err
			}
			// quic-go never closes a caller-provided PacketConn (createdConn
			// is false) — the SOCKS5 UDP relay (2 fds + monitor goroutine)
			// would leak on every connection teardown.  The conn's Context
			// closes exactly when the connection ends (pool removal,
			// CloseWithError, idle), so the relay's lifetime mirrors the
			// connection's.
			done := conn.Context().Done()
			go func() {
				defer zdnsutil.HandlePanic("QUIC proxy relay release")
				<-done
				_ = pconn.Close()
			}()
			return conn, nil
		}
		// Dial an IP literal from the resolution cache so quic-go's internal
		// per-dial resolution is skipped.  quic-go derives SNI from the
		// dial-addr hostname when ServerName is empty — pin it to the original
		// host first, so IP-dialing keeps the configured identity.
		dialAddr := key
		if host, _, splitErr := net.SplitHostPort(key); splitErr == nil && net.ParseIP(host) == nil && dialTLS.ServerName == "" {
			dialTLS.ServerName = host
		}
		if resolved, rErr := hostresolve.Default.ResolveUDPAddr(timeoutCtx, key); rErr == nil {
			dialAddr = resolved.String()
		}
		conn, err := quic.DialAddrEarly(timeoutCtx, dialAddr, dialTLS, c.getQUICConfig(configKey, server.SkipTLSVerify))
		if err == nil {
			if log.IsDebug() {
				log.Debugf("UPSTREAM: DoQ negotiated for %s — cipher=%s, resumed=%v, 0-RTT=%v",
					key, tls.CipherSuiteName(conn.ConnectionState().TLS.CipherSuite),
					conn.ConnectionState().TLS.DidResume, conn.ConnectionState().Used0RTT)
			}
		}
		return conn, err
	}

	if c.quicPool != nil {
		pc, err := c.quicPool.Acquire(ctx, poolKey, dialQUIC)
		if err != nil && (errors.Is(err, connpool.ErrNoAvailableSocket) ||
			errors.Is(err, connpool.ErrMaxConnsReached) ||
			errors.Is(err, connpool.ErrPoolShutdown)) {
			// The pool's saturation errors exist precisely to bound concurrent
			// dials — falling through to a per-query dial bypasses the caps
			// (same gate as the DoT path).
			return nil, err
		}
		if err == nil {
			response, err := c.doQUICQuery(ctx, pc.Conn, msg, c.timeout)
			if err == nil {
				return response, nil
			}
			// RFC 9250: 0-RTT rejection requires a FRESH connection — retrying
			// on the rejected conn (relying on quic-go's internal fallback)
			// can leave an invalidated connection in the pool. Remove it,
			// reset the token store, and dial anew.
			if errors.Is(err, quic.Err0RTTRejected) {
				c.resetQUICConfig(configKey)
				c.quicPool.Remove(pc)
				if fresh, aErr := c.quicPool.Acquire(ctx, poolKey, dialQUIC); aErr == nil {
					response, err = c.doQUICQuery(ctx, fresh.Conn, msg, c.timeout)
					if err == nil {
						return response, nil
					}
					// Second failure on the fresh conn — the 0-RTT rejection
					// invalidated it too; remove it so it never re-enters
					// the pool (policy: rejected conns must not be reused).
					c.quicPool.Remove(fresh)
				}
			} else if isQUICConnFatal(err) || pc.Conn.Context().Err() != nil {
				// Remove ONLY on transport-fatal errors or a dead conn
				// context; deadline expiry and stream-quota congestion are
				// transient, and removing the shared conn fails every
				// multiplexed in-flight query.
				c.quicPool.Remove(pc)
			}
			if log.IsDebug() {
				log.Debugf("UPSTREAM: pooled DoQ query to %s failed: %v, retrying with new connection", server.Address, err)
			}
		}
	}

	// A canceled/expired context can never succeed past this point, and a
	// fresh dial on it burns a handshake nobody waits for.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	conn, err := dialQUIC(ctx, key)
	if err != nil {
		if errors.Is(err, quic.Err0RTTRejected) {
			c.resetQUICConfig(configKey)
		}
		return nil, fmt.Errorf("QUIC dial: %w", err)
	}

	response, err := c.doQUICQuery(ctx, conn, msg, c.timeout)
	if err != nil {
		if errors.Is(err, quic.Err0RTTRejected) {
			// RFC 9250: 0-RTT rejection invalidates the connection — close
			// it, reset the token store, and dial a FRESH connection (the
			// rejected conn must never re-enter the pool).
			c.resetQUICConfig(configKey)
			_ = conn.CloseWithError(doq.QUICCodeNoError, "0-RTT rejected")
			conn, err = dialQUIC(ctx, key)
			if err == nil {
				response, err = c.doQUICQuery(ctx, conn, msg, c.timeout)
				if err == nil {
					if c.quicPool != nil {
						c.quicPool.Put(poolKey, conn)
					} else {
						_ = conn.CloseWithError(doq.QUICCodeNoError, "no pool, discarding")
					}
					return response, nil
				}
			}
		}
		// conn may be nil when the post-rejection re-dial failed — the
		// rejected connection was already closed above.
		if conn != nil {
			_ = conn.CloseWithError(doq.QUICCodeNoError, "query failed")
		}
		return nil, err
	}

	if c.quicPool != nil {
		c.quicPool.Put(poolKey, conn)
	} else {
		_ = conn.CloseWithError(doq.QUICCodeNoError, "no pool, discarding")
	}
	return response, nil
}

// doQUICQuery opens a stream on the QUIC connection and performs the DNS
// exchange.
func (c *Client) doQUICQuery(ctx context.Context, conn *quic.Conn, msg *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	// Short budget for the stream open (see DefaultQUICStreamOpenTimeout):
	// an exhausted stream quota must not block the query for the full
	// timeout — the pool removes the connection and dials a fresh one.
	streamCtx, streamCancel := context.WithTimeout(ctx, config.DefaultQUICStreamOpenTimeout)
	defer streamCancel()
	stream, err := conn.OpenStreamSync(streamCtx)
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer func() {
		// RFC 9250 §4.3.1: cancel with DOQ_REQUEST_CANCELLED on shutdown.
		if ctx.Err() != nil {
			stream.CancelRead(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))
		}
		_ = stream.Close()
	}()

	_ = stream.SetDeadline(time.Now().Add(timeout))
	// Fail fast on ctx cancellation like the DoT/DTLS/DTLCP transports:
	// stream I/O is not ctx-aware, so without this a cancelled
	// query (client disconnect, shutdown) leaves the goroutine and stream
	// blocked until the full timeout elapses.
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))
		stream.CancelWrite(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))
	})
	defer stop()

	originalID := msg.ID
	msg.ID = 0

	// RFC 9250 §5.4: with no QUIC packet-level padding configured, DoQ MUST
	// pad every query with the EDNS(0) padding extension (RFC 8467 §4.1
	// block alignment — the aligned edge pads one full block, so every
	// query carries the option).  The option rides this query only — the
	// response's padding is the remote server's §5.4 obligation, a re-send
	// on another line must not carry it, and the optionless-retry re-pad
	// strips the previous attempt's option inside addPadding.
	edns.PadQuery(msg)

	err = msg.Pack()
	// The RFC 9250 wire format (2-byte length prefix + message, ID=0) is
	// exactly the fork-style packed Msg.Data — write it as-is.
	msgData := msg.Data
	if err != nil {
		msg.ID = originalID
		msg.Data = nil // drop the ID-0 wire: a stale packed buffer must never be resent (pool.Conn contract)
		return nil, fmt.Errorf("pack: %w", err)
	}

	if _, err := stream.Write(msgData); err != nil {
		msg.ID = originalID
		msg.Data = nil
		return nil, fmt.Errorf("write: %w", err)
	}
	// RFC 9250 §4.1: the client MUST indicate through the STREAM FIN
	// mechanism that no further data will be sent.  A compliant server MAY
	// defer processing the query until the FIN arrives, so the send side is
	// closed here — before reading — while the receive direction stays
	// open.  quic-go's Stream.Close finishes the send direction only; the
	// deferred Close below is idempotent.
	_ = stream.Close()

	respBuf := pool.DefaultBuffer.Get()
	defer pool.DefaultBuffer.Put(respBuf)

	if _, err := io.ReadFull(stream, respBuf[:zdnsutil.DNSFramePrefixLen]); err != nil {
		msg.ID = originalID
		msg.Data = nil
		return nil, fmt.Errorf("read length prefix: %w", err)
	}
	msgLen := binary.BigEndian.Uint16(respBuf[:zdnsutil.DNSFramePrefixLen])
	if msgLen == 0 {
		msg.ID = originalID
		msg.Data = nil
		return nil, errors.New("invalid response length: 0")
	}

	// Read the body behind the already-read prefix so the frame can be
	// delivered as fork-style Msg.Data.
	var frame []byte
	if int(msgLen)+zdnsutil.DNSFramePrefixLen <= len(respBuf) {
		frame = respBuf[:zdnsutil.DNSFramePrefixLen+int(msgLen)]
	} else {
		frame = make([]byte, zdnsutil.DNSFramePrefixLen+int(msgLen))
		copy(frame, respBuf[:zdnsutil.DNSFramePrefixLen])
	}

	if _, err := io.ReadFull(stream, frame[zdnsutil.DNSFramePrefixLen:]); err != nil {
		msg.ID = originalID
		msg.Data = nil
		return nil, fmt.Errorf("read message body: %w", err)
	}

	response := pool.DefaultMessage.Get()
	response.Data = frame
	if err := response.Unpack(); err != nil {
		msg.ID = originalID
		msg.Data = nil
		response.Data = nil
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("unpack: %w", err)
	}
	response.Data = nil

	// RFC 9250 §4.2.1: the DNS message ID MUST be zero on DoQ. A
	// non-zero ID indicates a protocol violation — discard the response
	// instead of silently rewriting the ID (the stream is 1:1 so the
	// query is unambiguous, but the violation must not be papered over).
	if response.ID != 0 {
		msg.ID = originalID
		msg.Data = nil
		pool.DefaultMessage.Put(response)
		return nil, errors.New("response message ID is non-zero (RFC 9250 §4.2.1 violation)")
	}

	msg.ID = originalID
	response.ID = originalID

	return response, nil
}

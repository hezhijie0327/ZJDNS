package tls

import (
	"bufio"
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
	ztransport "zjdns/server/transport"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/protocol"
)

// dtlsStreamConn adapts a pion dtls.Conn to stream semantics for the
// connection pool's readLoop.  pion's Read requires a buffer large enough for
// one decrypted record and rejects small reads ("buffer is too small") — the
// pool reads the 2-byte DNS length prefix first, which would fail on the raw
// conn.  The bufio reader fills from the conn in large chunks and serves
// arbitrary-size reads from its buffer.
type dtlsStreamConn struct {
	r *bufio.Reader
	net.Conn
}

// Read serves reads of any size from the buffered stream.
func (c *dtlsStreamConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ExecuteDTLS performs a DNS-over-DTLS query (RFC 8094).  DNS messages ride
// bare records (RFC 8094 §3.3: one DNS message per DTLS application-data
// record — the 2-byte framing of RFC 7858 §3.3 is a TCP/TLS rule and does
// not apply).  Uses the pipelined connection pool when available (one DTLS
// connection multiplexes many queries), falling back to a per-query dial.
func (c *Client) ExecuteDTLS(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	proxyDialer := c.getProxy(server)
	poolKey := transportKey(server.Address, server.ServerName, server.SkipTLSVerify, server.Proxy) + tlsSessionKeySuffix(server)

	if c.dtlsPool != nil {
		pc, acqErr := c.dtlsPool.AcquireBare(ctx, poolKey, server.Address, func(dialCtx context.Context, addr string) (net.Conn, error) {
			return c.dialDTLSConn(dialCtx, addr, server, proxyDialer)
		})
		if acqErr == nil {
			response, exErr := pc.Exchange(ctx, msg)
			if exErr == nil {
				return response, nil
			}
			if pc.IsDead() {
				c.dtlsPool.Remove(pc)
			}
			if log.IsDebug() {
				log.Debugf("UPSTREAM: pipelined DTLS query to %s failed: %v, falling back", server.Address, exErr)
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

	// Non-pooled fallback: manual dial + DTLS handshake + DNS exchange.
	conn, err := c.dialDTLSConn(ctx, server.Address, server, proxyDialer)
	if err != nil {
		return nil, err
	}
	defer zdnsutil.CloseWithLog(conn, "DTLS connection", "UPSTREAM")

	// pion's read deadline defaults to never expiring — restore ctx-bound
	// deadlines so a lost datagram cannot hang the read (and its goroutine
	// and socket) forever.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}

	// RFC 8094 §3.3: DNS over DTLS carries ONE bare message per record —
	// the fork-style Msg.Data prefix is fork-internal and never written.
	if _, err := conn.Write(msg.Data[dns.MsgPrefixSize:]); err != nil {
		return nil, fmt.Errorf("write query: %w", err)
	}

	respBuf := pool.DefaultBuffer.Get()
	defer pool.DefaultBuffer.Put(respBuf)
	// Read with the prefix reserved so UnpackDTLSRecord can wrap a bare
	// record in place; a legacy framed record (RFC 1035 §4.2.2) is accepted
	// too.
	n, err := conn.Read(respBuf[dns.MsgPrefixSize:])
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	response := pool.DefaultMessage.Get()
	if err := zdnsutil.UnpackDTLSRecord(response, respBuf, n); err != nil {
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("unpack response: %w", err)
	}
	// Reject ID mismatches like the TLS/plain-TCP paths — silently
	// rewriting the ID would accept a datagram belonging to another query.
	if response.ID != msg.ID {
		pool.DefaultMessage.Put(response)
		return nil, fmt.Errorf("response id mismatch: expected %d, got %d", msg.ID, response.ID)
	}
	if log.IsDebug() {
		log.Debugf("UPSTREAM: DTLS query to %s succeeded", server.Address)
	}
	return response, nil
}

// dialDTLSConn dials a DTLS connection and completes the handshake.  The
// returned connection is owned by the caller (or the pool) and must be closed.
func (c *Client) dialDTLSConn(ctx context.Context, addr string, server *config.UpstreamServer, proxyDialer proxy.Dialer) (net.Conn, error) {
	tlsConfig := c.stdTLSConfig(server)

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("parse address %s: %w", addr, err)
	}
	serverAddr := net.JoinHostPort(host, port)

	var dtlsOpts []dtls.ClientOption
	// DTLS 1.3 preferred, 1.2 fallback for older servers (RFC 9147 §4.2.2).
	// NOTE: our own server is 1.3-only (see server/protocol/tls/dtls.go) —
	// a dual-version [1.2,1.3] server still deadlocks this dual-stack client
	// in current pion (dual-stack server HRR exchange never completes).
	// Revisit when pion fixes the dual-stack server path.
	dtlsOpts = append(dtlsOpts,
		dtls.WithMinVersion(protocol.Version1_2),
		dtls.WithMaxVersion(protocol.Version1_3),
	)
	if server.SkipTLSVerify {
		dtlsOpts = append(dtlsOpts, dtls.WithInsecureSkipVerify(true))
	}
	// Outbound mTLS (RFC 8446 §4.3.2/§4.4.2): present the configured
	// identity when the upstream requests one.
	if pair := c.clientCert(server); pair != nil && !pair.failed {
		dtlsOpts = append(dtlsOpts, dtls.WithCertificates(pair.std))
	}
	sni := tlsConfig.ServerName
	if sni == "" && !server.SkipTLSVerify {
		// pion derives SNI from the dial addr when ServerName is unset — with
		// the dial addr switching to a cached IP, pin the original hostname
		// (hostresolve SNI safety contract).
		if h, _, err := net.SplitHostPort(serverAddr); err == nil && net.ParseIP(h) == nil {
			sni = h
		}
	}
	if sni != "" {
		dtlsOpts = append(dtlsOpts, dtls.WithServerName(sni))
	}
	if c.dtlsSessions != nil {
		dtlsOpts = append(dtlsOpts, dtls.WithSessionStore(c.dtlsSessions))
	}
	dtlsOpts = append(dtlsOpts, dtls.WithVerifyConnection(func(state *dtls.State) error {
		// Stamp certificate pins (draft-denis-dns-stamps §6.2.1) after the
		// normal chain validation, also with skip_tls_verify — pion's state
		// carries the presented chain as raw DER.
		if len(server.CertHashes) > 0 && state.ServerName == ztransport.StampPinnedName(server) {
			if err := ztransport.VerifyCertPins(state.PeerCertificates, func(der []byte) []byte { return der }, server.CertHashes); err != nil {
				log.Warnf("TLS: certificate pin verification failed for %s: %v", server.Address, err)
				return err
			}
		}
		if log.IsDebug() {
			zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
				Role:       "UPSTREAM",
				Direction:  "DTLS negotiated for",
				RemoteAddr: serverAddr,
				Cipher:     state.CipherSuiteID.String(),
			})
		}
		return nil
	}))

	var conn net.Conn
	if proxyDialer != nil {
		pconn, pErr := proxyDialer.ListenPacket(ctx)
		if pErr != nil {
			return nil, fmt.Errorf("proxy ListenPacket: %w", pErr)
		}
		udpAddr, rErr := hostresolve.Default.ResolveUDPAddr(ctx, serverAddr)
		if rErr != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("resolve %s: %w", serverAddr, rErr)
		}
		conn, pErr = dtls.Client(pconn, udpAddr, dtlsOpts...)
		if pErr != nil {
			_ = pconn.Close()
			return nil, fmt.Errorf("client %s: %w", serverAddr, pErr)
		}
	} else {
		udpAddr, rErr := hostresolve.Default.ResolveUDPAddr(ctx, serverAddr)
		if rErr != nil {
			return nil, fmt.Errorf("resolve %s: %w", serverAddr, rErr)
		}
		conn, rErr = dtls.Dial("udp", udpAddr, dtlsOpts...)
		if rErr != nil {
			return nil, fmt.Errorf("dial %s: %w", serverAddr, rErr)
		}
	}

	// Run the handshake explicitly under the caller's context, bounded by a
	// short handshake deadline: pion's implicit handshake (triggered by the
	// first write) uses context.Background, and the dual-stack client's
	// version negotiation can HANG against an unresponsive or racing server
	// (observed on loopback at ~1 dial in 1e5 under concurrent cold-start —
	// the client-side mirror of the dual-stack server deadlock documented in
	// server/protocol/tls/dtls.go).  Without the bound, one hung handshake
	// burns the whole 9s query budget; with it, the dial fails fast and the
	// caller's existing fallback (a fresh non-pooled dial) recovers in one
	// round.
	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, config.DefaultDTLSHandshakeTimeout)
	defer cancelHandshake()
	if hc, ok := conn.(interface{ HandshakeContext(context.Context) error }); ok {
		if err := hc.HandshakeContext(handshakeCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("handshake %s: %w", serverAddr, err)
		}
	}
	return &dtlsStreamConn{r: bufio.NewReaderSize(conn, 65535), Conn: conn}, nil
}

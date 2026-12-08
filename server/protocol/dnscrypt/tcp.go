package dnscrypt

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// tcpResponseWriter writes DNSCrypt-encrypted responses over TCP.  One
// transaction per connection (§5.4.4) means exactly one writer exists per
// connection — no write serialization is needed; the write itself is fast
// (one writev).
type tcpResponseWriter struct {
	conn    net.Conn
	req     *dns.Msg
	query   *dnscryptcrypto.EncryptedQuery
	encrypt func(m *dns.Msg, q *dnscryptcrypto.EncryptedQuery, isUDP bool) ([]byte, error)
}

// tcpCloseWriter is the half-close capability of *net.TCPConn; asserted as an
// interface so any wrapper that promotes CloseWrite qualifies too.
type tcpCloseWriter interface {
	CloseWrite() error
}

const (
	defaultReadTimeout  = config.DefaultDNSCryptReadTimeout
	defaultWriteTimeout = config.DefaultDNSCryptWriteTimeout
	// tcpDrainTimeout bounds the post-response drain of the one-transaction
	// close: the client is expected to close at once (§5.4.4 mandates one
	// transaction per connection), a misbehaving peer holds its worker slot
	// at most this long.
	tcpDrainTimeout = 2 * time.Second
)

func (w *tcpResponseWriter) LocalAddr() net.Addr  { return w.conn.LocalAddr() }
func (w *tcpResponseWriter) RemoteAddr() net.Addr { return w.conn.RemoteAddr() }

func (w *tcpResponseWriter) WriteMsg(_ context.Context, m *dns.Msg) error {
	dnscryptcrypto.Normalize("tcp", w.req, m, 0)
	res, err := w.encrypt(m, w.query, false)
	if err != nil {
		return fmt.Errorf("encrypting response: %w", err)
	}
	if err := w.conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout)); err != nil {
		return fmt.Errorf("setting write deadline: %w", err)
	}
	return dnscryptcrypto.WritePrefixed(res, w.conn)
}

// serveTCP listens for and handles DNSCrypt TCP connections.  It blocks until
// the server context is cancelled or the listener is closed.
func (s *Server) serveTCP(ctx context.Context, listener net.Listener) {
	defer zdnsutil.HandlePanic("DNSCrypt TCP server")

	// Add under s.mu: Shutdown swaps s.wg under the same lock.
	s.mu.Lock()
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	for s.isStarted() {
		select {
		case <-ctx.Done():
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			if !s.isStarted() {
				return
			}
			if !zdnsutil.IsTemporaryError(err) {
				// Non-temporary accept errors (EMFILE etc.) are usually
				// transient resource conditions — returning here would take
				// the whole TCP listener down permanently with only a Debug
				// line. Back off and keep serving, like the TLS listeners.
				log.Warnf("DNSCRYPT: TCP accept failed: %v — retrying", err)
				time.Sleep(config.DefaultAcceptRetryDelay)
				continue
			}
			// Temporary error: back off too, or a sustained condition spins
			// at 100% CPU (all other accept loops sleep on retry).
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}

		// Track the connection for graceful shutdown.
		s.mu.Lock()
		s.tcpConns[conn] = struct{}{}
		s.mu.Unlock()

		select {
		case s.workerCap <- struct{}{}:
		default:
			// Drop the connection instead of spawning unbounded goroutines.
			_ = conn.Close()
			s.mu.Lock()
			delete(s.tcpConns, conn)
			s.mu.Unlock()
			continue
		}

		// wg.Go must run under s.mu: Shutdown swaps s.wg under the same lock
		// (server.go) and then Waits on the previous group. Adding under the
		// lock guarantees Add either joins the waited group or the fresh
		// (cancelled) one — never an Add-during-Wait on the swapped-out group.
		// A READ lock suffices (see udp.go serveUDP).
		s.mu.RLock()
		s.wg.Go(func() {
			defer zdnsutil.HandlePanic("DNSCrypt TCP handler")
			defer func() { <-s.workerCap }()
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.tcpConns, conn)
				s.mu.Unlock()
			}()
			s.handleTCPConnection(ctx, conn)
		})
		s.mu.RUnlock()
	}
}

// HandleSharedTCPConn processes a single TCP connection received via a
// shared-port listener.  conn already includes the demux-buffered prefix
// bytes (replayed via bufferedConn).  This is the shared-port counterpart
// of the per-connection logic inside serveTCP.
func (s *Server) HandleSharedTCPConn(ctx context.Context, conn net.Conn) {
	if !s.isStarted() {
		_ = conn.Close()
		return
	}

	s.mu.Lock()
	s.tcpConns[conn] = struct{}{}
	s.mu.Unlock()

	select {
	case s.workerCap <- struct{}{}:
	default:
		_ = conn.Close()
		s.mu.Lock()
		delete(s.tcpConns, conn)
		s.mu.Unlock()
		return
	}

	// READ lock suffices for the Add-during-Wait guarantee (see serveTCP).
	s.mu.RLock()
	s.wg.Go(func() {
		defer zdnsutil.HandlePanic("Shared DNSCrypt TCP handler")
		defer func() { <-s.workerCap }()
		defer func() {
			_ = conn.Close()
			s.mu.Lock()
			delete(s.tcpConns, conn)
			s.mu.Unlock()
		}()
		s.handleTCPConnection(ctx, conn)
	})
	s.mu.RUnlock()
}

// handleTCPConnection serves exactly ONE request/response transaction per
// connection, then closes gracefully (§5.4.4: "After having received a
// response from the resolver, the client and the resolver MUST close the TCP
// connection to ensure security and comply with this revision of the
// protocol, which prohibits multiple transactions over the same TCP
// connection.").  The graceful half-close + short drain avoids a RST that
// could cost the client its response, without re-admitting pipelining: any
// frame pushed after the first is discarded by the drain.
func (s *Server) handleTCPConnection(ctx context.Context, conn net.Conn) {
	// One frame deadline: an idle-but-open connection must not occupy the
	// worker slot indefinitely.
	if err := conn.SetReadDeadline(time.Now().Add(defaultReadTimeout)); err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: TCP SetReadDeadline failed for %s: %v", conn.RemoteAddr(), err)
		}
		return
	}

	b, err := dnscryptcrypto.ReadPrefixed(conn)
	if err != nil {
		if s.isStarted() && log.IsDebug() {
			log.Debugf("DNSCRYPT: TCP read from %s failed: %v", conn.RemoteAddr(), err)
		}
		return
	}

	if err := s.handleTCPMsg(ctx, b, conn); err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: TCP message handling failed: %v", err)
		}
	}
	s.closeTCPGracefully(conn)
}

// closeTCPGracefully half-closes the connection (the client sees a complete
// response stream) and drains until the peer closes or the drain deadline
// expires, per the §5.4.4 one-transaction close.  The caller owns the final
// Close.  A conn that does not expose CloseWrite (the shared-port path hands
// over a demux bufferedConn) skips the half-close: a §5.4.4 client closes
// after reading the response, ending the drain at EOF, and the drain
// deadline bounds a misbehaving peer.
func (s *Server) closeTCPGracefully(conn net.Conn) {
	if cw, ok := conn.(tcpCloseWriter); ok {
		if err := cw.CloseWrite(); err != nil && log.IsDebug() {
			log.Debugf("DNSCRYPT: TCP CloseWrite for %s failed: %v", conn.RemoteAddr(), err)
		}
	}
	if log.IsDebug() {
		log.Debugf("DNSCRYPT: TCP transaction complete for %s — closing connection (draft-denis-dprive-dnscrypt §5.4.4)", conn.RemoteAddr())
	}
	if err := conn.SetReadDeadline(time.Now().Add(tcpDrainTimeout)); err != nil {
		return
	}
	var sink [512]byte
	for {
		if _, err := conn.Read(sink[:]); err != nil {
			return // EOF (normal one-transaction close) or timeout or reset
		}
	}
}

// handleTCPMsg processes the single TCP-framed message of the connection: an
// anonymized relay query (§10.3), a certificate handshake, or an encrypted
// query.  A message-level error (malformed frame) returns an error — the
// caller tears the connection down since the stream is suspect.
func (s *Server) handleTCPMsg(ctx context.Context, b []byte, conn net.Conn) error {
	if len(b) < dnscryptcrypto.MinDNSPacketSize {
		return dnscryptcrypto.ErrTooShort
	}

	// Anonymized DNSCrypt relay target: validated and forwarded wholesale
	// (the relayed payload is opaque — never handed to the handshake or
	// decrypt paths; §10.2: the TCP length prefix is already stripped, the
	// upstream hop goes over UDP, the response goes out with a fresh prefix).
	// Sits after the length gate and before the client magic checks so relay
	// queries cannot collide with either.
	if s.relayHandles(b) {
		s.handleAnonymizedTCP(ctx, b, conn)
		return nil
	}
	if s.relayMode == relayModeRelay {
		// Pure relay (draft-denis-dprive-dnscrypt §10.3): no decrypting
		// duty — refuse the frame (the §5.4.4 half-close still runs, so
		// the connection lifecycle stays uniform).
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: regular TCP frame refused — pure relay listener")
		}
		return nil
	}

	// dnscryptcrypto.Certificate handshake or encrypted query?
	if !s.hasClientMagic(b[:dnscryptcrypto.ClientMagicSize]) && !bytes.Equal(b[:dnscryptcrypto.PQResumeMagicLen], dnscryptcrypto.PQResumeMagic[:]) {
		reply, err := s.handleHandshake(b, false)
		if err != nil {
			return fmt.Errorf("handshake: %w", err)
		}
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: TCP handshake response sent to %s", conn.RemoteAddr())
		}
		if err := conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout)); err != nil {
			return fmt.Errorf("setting write deadline: %w", err)
		}
		return dnscryptcrypto.WritePrefixed(reply, conn)
	}

	// Decrypt the query.
	m, q, err := s.decrypt(b)
	if err != nil {
		return fmt.Errorf("decrypting TCP query: %w", err)
	}
	if log.IsDebug() {
		log.Debugf("DNSCRYPT: decrypted TCP query from %s", conn.RemoteAddr())
	}
	// decrypt allocates from pool.DefaultMessage — return it after the
	// response frame is written (serveDNS/WriteMsg read m until they
	// return; serveDNS's identity guard already normalised resp == m).
	defer pool.DefaultMessage.Put(m)

	rw := &tcpResponseWriter{
		conn:    conn,
		req:     m,
		query:   q,
		encrypt: s.encrypt,
	}
	return s.serveDNS(ctx, rw, m, config.ProtoDNSCryptTCP)
}

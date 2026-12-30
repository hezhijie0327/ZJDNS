package tls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/doq"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// h3QUICConfig builds the server-side DoH3 quic.Config shared by the
// standalone and shared-port paths — the single implementation so the stream
// bounds and idle handling cannot drift.  idleTimeout is a parameter so the
// tests can shorten the negotiated idle window.
// inboundH3QUICConfig is inboundQUICConfig for the DoH3 listener — the same
// 0-RTT refusal when client authentication is armed (RFC 9001 §4.6.2).
func (s *Server) inboundH3QUICConfig(idleTimeout time.Duration) *quic.Config {
	return h3QUICConfig(idleTimeout, s.cfg.ClientCAFile == "")
}

func h3QUICConfig(idleTimeout time.Duration, allow0RTT bool) *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:        idleTimeout,
		MaxIncomingStreams:    config.DefaultHTTP3MaxIncomingStreams,
		MaxIncomingUniStreams: config.DefaultHTTP3MaxIncomingUniStreams,
		Allow0RTT:             allow0RTT,
		// No server-side KeepAlivePeriod (same reasoning as doqQUICConfig):
		// the http3.Server IdleTimeout below reaps request-idle connections,
		// and a transport-layer PING would only defeat MaxIdleTimeout.
		InitialStreamReceiveWindow:     config.DefaultQUICStreamReceiveWindow,
		MaxStreamReceiveWindow:         config.DefaultQUICStreamReceiveWindow,
		InitialConnectionReceiveWindow: config.DefaultQUICConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     config.DefaultQUICConnectionReceiveWindow,
	}
}

func (s *Server) startDOH3Server(port string) error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", port)
	if err != nil {
		return fmt.Errorf("DoH3 address resolution: %w", err)
	}

	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)

	tlsConfig := s.QUICTLSConfig().Clone()
	tlsConfig.NextProtos = config.NextProtoDOH3

	quicConfig := s.inboundH3QUICConfig(config.DefaultQUICServerIdleTimeout)

	s.listenerMu.Lock()
	// IdleTimeout is the HTTP/3-layer idle bound: QUIC-layer trickles
	// (ACKs, PINGs — which reset the transport MaxIdleTimeout) do NOT
	// reset it, so a client that keeps the connection transport-alive
	// while sending no requests is still closed.  Create only when nil —
	// the shared-port path may already have built it, and replacing it
	// abandons the serving instance (Shutdown only stops the newest).
	if s.h3Server == nil {
		s.h3Server = &http3.Server{Handler: s.h3Handler, IdleTimeout: config.DefaultQUICServerIdleTimeout, MaxHeaderBytes: config.DefaultHTTPMaxHeaderBytes}
	}
	s.listenerMu.Unlock()

	for _, addr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return fmt.Errorf("resolve UDP address %s: %w", addr, err)
		}

		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return fmt.Errorf("UDP listen on %s: %w", addr, err)
		}
		s.listenerMu.Lock()
		s.h3Conns = append(s.h3Conns, conn)
		s.listenerMu.Unlock()

		transport := &quic.Transport{
			Conn:                conn,
			VerifySourceAddress: makeAddrValidator(addrCache),
		}
		s.listenerMu.Lock()
		s.h3Transports = append(s.h3Transports, transport)
		s.listenerMu.Unlock()

		listener, err := transport.ListenEarly(tlsConfig, quicConfig)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("DoH3 listen on %s: %w", addr, err)
		}
		s.listenerMu.Lock()
		s.h3Listeners = append(s.h3Listeners, listener)
		s.listenerMu.Unlock()

		capturedH3 := listener
		s.groups.h3.Go(func() error {
			defer zdnsutil.HandlePanic("DoH3 server")
			// The accept/admission loop lives in handleHTTP3Connections.
			s.handleHTTP3Connections(capturedH3, addrCache)
			return nil
		})
	}

	log.Infof("TLS: DoH3 server started on %v", addrs)
	return nil
}

// handleHTTP3Connections runs the accept loop for DoH3 QUIC connections.
// Shared with HandleHTTP3FromPacketConn (shared-port mode) and
// startDOH3Server (standalone mode) — the single implementation so the
// stream bounds and admission cap cannot drift between the two paths.
// addrCache is THIS listener's Retry-whitelist cache — the same instance
// bound to the transport's VerifySourceAddress — passed as a parameter
// because shared-port mode runs one handler per UDP dispatch shard and a
// server field would be last-wins across shards.
func (s *Server) handleHTTP3Connections(h3Listener *quic.EarlyListener, addrCache *lrumap.Map[string, time.Time]) {
	var acceptStreak zdnsutil.AcceptStreak
	for {
		conn, err := h3Listener.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			acceptStreak.Failure("TLS", "DoH3 accept", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		acceptStreak.Success()
		if conn == nil {
			continue
		}

		// Admission cap: quic.Config only limits streams, not
		// connections — a single client could otherwise open
		// unbounded QUIC connections and exhaust goroutines.
		select {
		case s.quicConnSem <- struct{}{}:
		default:
			if log.IsDebug() {
				log.Debugf("TLS: DoH3 connection limit reached, rejecting %s", conn.RemoteAddr())
			}
			_ = conn.CloseWithError(doq.QUICCodeExcessiveLoad, "connection limit reached")
			continue
		}
		s.groups.h3.Go(func() error {
			defer zdnsutil.HandlePanic("DoH3 connection handler")
			defer func() { <-s.quicConnSem }()
			s.listenerMu.Lock()
			h3 := s.h3Server
			s.listenerMu.Unlock()
			if h3 == nil {
				_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "h3 server not started")
				return nil
			}
			// The Retry whitelist only takes addresses whose handshake
			// COMPLETED (RFC 9000 §8.1.1) — the mark waits for the
			// handshake instead of riding the accept.
			go markWhenHandshakeComplete(conn, addrCache)
			// Inbound mTLS × 0-RTT (RFC 8446 §4.4.2 ordering × §8 replay,
			// RFC 9001 §4.6): the http3 server serves request streams the
			// moment they arrive — a 0-RTT request rides the ClientHello and
			// would reach the handler before the client certificate flight
			// is verified.  With client authentication armed, ServeQUICConn
			// starts only after the handshake completes; the wait is bounded
			// by the handshake timeout so a flood of never-completing
			// replays cannot hold the admission slots.
			if s.cfg.ClientCAFile != "" {
				handshakeCtx, cancelHandshake := context.WithTimeout(s.ctx, config.DefaultTLSHandshakeTimeout)
				select {
				case <-conn.HandshakeComplete():
				case <-conn.Context().Done():
					cancelHandshake()
					return nil
				case <-handshakeCtx.Done():
					// The handshake never completed within the budget —
					// close the conn instead of letting it drift until
					// quic-go's own idle/handshake ceiling.
					cancelHandshake()
					_ = conn.CloseWithError(doq.QUICCodeNoError, "handshake timeout")
					return nil
				}
				cancelHandshake()
			}
			if err := h3.ServeQUICConn(conn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				if log.IsDebug() {
					log.Debugf("TLS: DoH3 connection failed: %v", err)
				}
			}
			return nil
		})
	}
}

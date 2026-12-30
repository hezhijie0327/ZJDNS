package tls

import (
	"fmt"
	"net"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/protocol/shared"

	eTLS "gitlab.com/go-extension/tls"
)

// warnKTLSNotTCPConn surfaces, once, that kernel TLS offload was requested
// but the conn under eTLS is not a raw *net.TCPConn — eTLS skips offload
// silently in that case (see internal/ktls).
var warnKTLSNotTCPConn sync.Once

func (s *Server) startDOTServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.cfg.TLSPort)
	if err != nil {
		return fmt.Errorf("DoT address resolution: %w", err)
	}

	for _, addr := range addrs {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP listen on %s: %w", addr, err)
		}

		rawListener := &debugListener{Listener: &zdnsutil.TCPKeepAliveListener{Listener: listener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}, name: "DoT"}

		dotTLSConfig := s.tlsConfig.Clone()
		dotTLSConfig.NextProtos = config.NextProtoDOT
		dotTLSConfig.GetConfigForClient = s.getConfigForClient(config.NextProtoDOT)

		dotListener := eTLS.NewListener(rawListener, dotTLSConfig)
		s.listenerMu.Lock()
		s.dotListeners = append(s.dotListeners, dotListener)
		s.listenerMu.Unlock()

		capturedDot := dotListener
		s.groups.dot.Go(func() error {
			defer zdnsutil.HandlePanic("DoT server")
			s.handleDOTConnections(capturedDot)
			return nil
		})
	}

	log.Infof("TLS: DoT server started on %v", addrs)
	return nil
}

func (s *Server) handleDOTConnections(dotListener net.Listener) {
	var acceptStreak zdnsutil.AcceptStreak
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		conn, err := dotListener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			acceptStreak.Failure("TLS", "DoT accept", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		acceptStreak.Success()

		if log.IsDebug() {
			log.Debugf("TLS: DoT TCP accepted from %s, TLS handshake pending", conn.RemoteAddr())
		}

		// Bound the pre-handshake phase: a flood of idle TCP connections
		// that never complete the TLS handshake would otherwise hold a
		// shared errgroup slot for the full DefaultTCPPoolIdleTimeout,
		// starving the other TLS-family listeners. The handler re-arms
		// the read deadline after the handshake.
		_ = conn.SetDeadline(time.Now().Add(config.DefaultTLSHandshakeTimeout))

		// Track the conn so Shutdown can wake it (the read loop blocks in
		// io.ReadFull with a 60s idle deadline — without this, Shutdown
		// waits up to 60s per active connection).
		s.listenerMu.Lock()
		s.dotConns[conn] = struct{}{}
		s.listenerMu.Unlock()

		s.groups.dot.Go(func() error {
			defer zdnsutil.HandlePanic("DoT connection handler")
			defer func() {
				s.listenerMu.Lock()
				delete(s.dotConns, conn)
				s.listenerMu.Unlock()
				_ = conn.Close()
			}()
			if log.IsDebug() {
				log.Debugf("TLS: DoT starting connection handler for %s", conn.RemoteAddr())
			}
			s.handleDOTConnection(conn)
			return nil
		})
	}
}

func (s *Server) handleDOTConnection(conn net.Conn) {
	tlsConn, ok := conn.(*eTLS.Conn)
	if !ok {
		if log.IsDebug() {
			log.Debugf("TLS: DoT connection is not *eTLS.Conn, type=%T, remote=%s", conn, conn.RemoteAddr())
		}
		return
	}

	// Enable TCP keep-alive on the underlying connection so idle DoT
	// connections are not silently torn down by intermediate NAT/firewall
	// state timeouts. The keep-alive probes maintain the network path;
	// the per-frame read deadline (re-armed by the shared stream loop)
	// handles application-level idle connection cleanup.
	if tcpConn, ok := tlsConn.NetConn().(*net.TCPConn); ok {
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
	} else if s.cfg.KTLS != nil {
		warnKTLSNotTCPConn.Do(func() {
			log.Warnf("TLS: kernel offload requested but the DoT conn under eTLS is %T (want *net.TCPConn) — offload silently disabled for this path", tlsConn.NetConn())
		})
	}

	shared.ServeStream(tlsConn, s.ctx, s.handler, &shared.StreamConfig{
		Prefix:           "TLS",
		Meta:             &edns.RequestMeta{IsSecure: true, Protocol: config.ProtoTLS},
		IdleTimeout:      config.DefaultTCPPoolIdleTimeout,
		HandshakeTimeout: config.DefaultTLSHandshakeTimeout,
		// Client-name credential, strongest first: "{name}.{domain}" SAN or
		// CN of the verified mTLS client certificate ("" without mTLS or
		// when the certificate carries no usable identity), then the
		// "{name}.{domain}" SNI form.  ConnectionState() before the first
		// read returns a zero state.
		ClientName: func(net.Conn) string {
			cs := tlsConn.ConnectionState()
			if len(cs.PeerCertificates) > 0 {
				leaf := cs.PeerCertificates[0]
				if name := zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, s.cfg.Domain); name != "" {
					return name
				}
			}
			return zdnsutil.ClientNameFromSNI(cs.ServerName, s.cfg.Domain)
		},
	})
}

package tlcp

import (
	"errors"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/protocol/shared"

	"gitee.com/Trisia/gotlcp/tlcp"
)

// tcpKeepAliveListener wraps a net.Listener to enable TCP keep-alive.
type tcpKeepAliveListener struct {
	net.Listener
}

func (k *tcpKeepAliveListener) Accept() (net.Conn, error) {
	conn, err := k.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
	}
	return conn, nil
}

func (s *Server) startDOTServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.dotPort)
	if err != nil {
		return fmt.Errorf("resolve bind addrs: %w", err)
	}

	for _, addr := range addrs {
		rawListener, err := net.Listen("tcp", addr)
		if err != nil {
			// Fail fast, matching tls/tls.go and the server's own policy —
			// a configured endpoint that cannot bind is a configuration
			// error and must fail startup.
			return fmt.Errorf("TLCP DoT listen on %s: %w", addr, err)
		}

		tlcpCfg := s.tlcpConfig.Clone()
		tlcpCfg.NextProtos = config.NextProtoDOT
		tlcpListener := tlcp.NewListener(&tcpKeepAliveListener{Listener: rawListener}, tlcpCfg)

		s.listenerMu.Lock()
		s.dotListeners = append(s.dotListeners, tlcpListener)
		s.listenerMu.Unlock()

		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP DoT server")
			s.serveDOT(tlcpListener)
			return nil
		})
	}
	log.Infof("TLCP: DoT server started on %v (TLCP)", addrs)
	return nil
}

// ServeDOT accepts TLCP DoT connections from a listener (exported for shared-port Manager).
func (s *Server) ServeDOT(listener net.Listener) {
	s.serveDOT(listener)
}

func (s *Server) serveDOT(listener net.Listener) {
	defer zdnsutil.HandlePanic("TLCP DoT server")
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if log.IsDebug() {
				log.Debugf("TLCP: DoT accept failed: %v", err)
			}
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		// Track the conn so Shutdown can close it and unblock the blocking
		// read loop.
		s.listenerMu.Lock()
		s.dotConns[conn] = struct{}{}
		s.listenerMu.Unlock()

		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP DoT handler")
			defer func() {
				s.listenerMu.Lock()
				delete(s.dotConns, conn)
				s.listenerMu.Unlock()
			}()
			s.handleDOTConn(conn)
			return nil
		})
	}
}

func (s *Server) handleDOTConn(conn net.Conn) {
	defer zdnsutil.HandlePanic("TLCP DoT handler")
	defer func() { _ = conn.Close() }()

	domain := s.domain
	shared.ServeStream(conn, s.ctx, s.handler, &shared.StreamConfig{
		Prefix:           "TLCP",
		Meta:             &edns.RequestMeta{IsSecure: true, Protocol: config.ProtoTLCP},
		IdleTimeout:      config.DefaultTCPPoolIdleTimeout,
		HandshakeTimeout: config.DefaultTLSHandshakeTimeout,
		// gotlcp's listener hands over the conn with a lazy handshake —
		// ConnectionState() before the first read returns a zero state, so
		// the client name resolves after the first frame arrives.
		ClientName: func(c net.Conn) string {
			tc, ok := c.(*tlcp.Conn)
			if !ok {
				return ""
			}
			return zdnsutil.ClientNameFromSNI(tc.ConnectionState().ServerName, domain)
		},
	})
}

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
		tlcpListener := tlcp.NewListener(&zdnsutil.TCPKeepAliveListener{Listener: rawListener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}, tlcpCfg)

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
	var acceptStreak zdnsutil.AcceptStreak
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
			acceptStreak.Failure("TLCP", "DoT accept", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		acceptStreak.Success()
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
		// Credential precedence: the verified mTLS client certificate
		// (GB/T 38636 §6.4.5.7 dual certificate — PeerCertificates[0] is
		// the sign cert) outranks the client-chosen SNI string.
		ClientName: func(c net.Conn) string {
			tc, ok := c.(*tlcp.Conn)
			if !ok {
				return ""
			}
			cs := tc.ConnectionState()
			if len(cs.PeerCertificates) > 0 {
				leaf := cs.PeerCertificates[0]
				if name := zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, domain); name != "" {
					return name
				}
			}
			return zdnsutil.ClientNameFromSNI(cs.ServerName, domain)
		},
	})
}

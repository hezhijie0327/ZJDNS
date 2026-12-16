package plain

import (
	"context"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/protocol/shared"
)

// startTCP runs the DNS-over-TCP accept loop; each connection is served by
// the shared RFC 7766 stream loop (pooled frame buffers, a dedicated writer
// goroutine, bounded per-query workers).
func (s *Server) startTCP(g Group, ctx context.Context, handler edns.DNSHandler) error {
	if s.config.ListenerPort(config.ProtoTCP) == "" {
		return nil
	}

	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.config.ListenerPort(config.ProtoTCP))
	if err != nil {
		return fmt.Errorf("TCP address resolution: %w", err)
	}
	s.tcpMu.Lock()
	s.tcpConns = make(map[net.Conn]struct{})
	s.tcpMu.Unlock()
	// Note: if one bind address fails, previously started listeners continue
	// serving. The caller should cancel the context to stop them.
	for _, addr := range addrs {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP listen on %s: %w", addr, err)
		}
		// The accept loop below spawns one goroutine per connection — cap
		// concurrent connections at the listener (new connections queue in
		// the kernel backlog at the cap).
		limited := zdnsutil.NewLimitListener(&zdnsutil.TCPKeepAliveListener{Listener: listener}, config.DefaultServerGoroutineLimit)
		s.tcpMu.Lock()
		s.tcpListeners = append(s.tcpListeners, listener)
		s.tcpMu.Unlock()
		captured := limited
		g.Go(func() error {
			defer zdnsutil.HandlePanic("TCP server")
			s.acceptTCP(ctx, captured, handler)
			return nil
		})
	}
	log.Infof("PLAIN: TCP server started on %v", addrs)
	return nil
}

// acceptTCP accepts connections until ctx is cancelled.
func (s *Server) acceptTCP(ctx context.Context, listener net.Listener, handler edns.DNSHandler) {
	var acceptStreak zdnsutil.AcceptStreak
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			acceptStreak.Failure("PLAIN", "TCP accept", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		acceptStreak.Success()

		if tcpConn, ok := conn.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(config.DefaultTCPKeepAlivePeriod)
		}

		s.tcpMu.Lock()
		if s.tcpClosed {
			// Shutdown won between the Accept and this insert — the map is
			// gone; close the conn here or its fd leaks.
			s.tcpMu.Unlock()
			_ = conn.Close()
			return
		}
		s.tcpConns[conn] = struct{}{}
		s.tcpMu.Unlock()

		go func() {
			defer zdnsutil.HandlePanic("TCP connection handler")
			defer func() {
				s.tcpMu.Lock()
				delete(s.tcpConns, conn)
				s.tcpMu.Unlock()
				_ = conn.Close()
			}()
			shared.ServeStream(conn, ctx, handler, &shared.StreamConfig{
				Prefix:      "PLAIN",
				Meta:        &edns.RequestMeta{Protocol: config.ProtoTCP},
				IdleTimeout: config.DefaultTCPIdleTimeout,
			})
		}()
	}
}

// shutdownTCP closes the TCP listeners and all live connections.
func (s *Server) shutdownTCP() {
	s.tcpMu.Lock()
	defer s.tcpMu.Unlock()
	s.tcpClosed = true
	for _, l := range s.tcpListeners {
		_ = l.Close()
	}
	s.tcpListeners = nil
	for conn := range s.tcpConns {
		_ = conn.Close()
	}
	s.tcpConns = nil
}

package tls

import (
	"net"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pool"
	"zjdns/server/protocol/shared"

	"codeberg.org/miekg/dns"
	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/protocol"
)

// startDTLSServer binds UDP sockets and starts DTLS listeners for DNS-over-DTLS.
func (s *Server) startDTLSServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", s.cfg.DTLSPort)
	if err != nil {
		return err
	}

	for _, addr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}

		listener, err := dtls.ListenAddr("udp", udpAddr,
			// Dual-stack [1.2,1.3]: the pion dual-stack server HRR deadlock
			// (Flight 0 could not complete the HelloRetryRequest exchange with a
			// client still in version negotiation) is fixed upstream —
			// {dual-stack, pure-1.2, pure-1.3} clients all complete against a
			// dual-stack server. Pure-1.2 clients (e.g. RouteDNS) need the 1.2
			// floor; our upstream client is dual-stack (RFC 9147 §4.2.2).
			dtls.WithMinVersion(protocol.Version1_2),
			dtls.WithMaxVersion(protocol.Version1_3),
			dtls.WithCertificates(s.stdCert),
			dtls.WithSessionStore(lrumap.NewDTLSSessionStore(config.DefaultDTLSSessionCacheSize)),
			dtls.WithVerifyConnection(func(state *dtls.State) error {
				if log.IsDebug() {
					zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
						Role:       "TLS",
						Direction:  "DTLS handshake from",
						RemoteAddr: "client",
						Cipher:     state.CipherSuiteID.String(),
					})
				}
				return nil
			}),
		)
		if err != nil {
			return err
		}

		s.listenerMu.Lock()
		s.dtlsListeners = append(s.dtlsListeners, listener)
		s.listenerMu.Unlock()
		s.groups.dtls.Go(func() error {
			defer zdnsutil.HandlePanic("DTLS server")
			s.handleDTLSConnections(listener)
			return nil
		})
	}
	log.Infof("TLS: DTLS server started on %v", addrs)
	return nil
}

// handleDTLSConnections accepts DTLS connections and dispatches them to
// per-connection handlers.
func (s *Server) handleDTLSConnections(listener net.Listener) {
	defer zdnsutil.HandlePanic("DTLS accept loop")

	var acceptStreak zdnsutil.AcceptStreak
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-s.ctx.Done():
				return
			default:
				// Back off like every other accept loop (tls.go, quic.go,
				// tlcp.go, dnscrypt): a sustained temporary failure (EMFILE,
				// ENOBUFS) would otherwise spin this loop at 100% CPU.
				acceptStreak.Failure("TLS", "DTLS accept", err)
				time.Sleep(config.DefaultAcceptRetryDelay)
				continue
			}
		}
		acceptStreak.Success()

		s.groups.dtls.Go(func() error {
			defer zdnsutil.HandlePanic("DTLS connection")
			defer zdnsutil.CloseWithLog(conn, "DTLS connection", "TLS")
			shared.ServeDatagrams(conn, s.handler, &shared.DatagramConfig{
				Prefix:      "TLS",
				Name:        "DTLS",
				Meta:        &edns.RequestMeta{IsSecure: true, Protocol: config.ProtoDTLS},
				IdleTimeout: config.DefaultDTLSIdleTimeout,
				Write:       s.sendDTLSResponse,
			})
			return nil
		})
	}
}

// sendDTLSResponse writes a DTLS response in the framing the query used:
// RFC 1035 §4.2.2 length-prefixed, or bare per RFC 8094 §3.3 when the query
// was bare.  Returns true to continue the connection loop, false to close
// the connection.  The response is always returned to the pool
// (defer-protected).  The frame path (PMTU truncation preserving the
// trailing OPT per RFC 6891 §6.2.5, pooled frame buffer) is the shared
// dnsutil.WriteDTLSFrame, used by the DTLCP twin as well.
func (s *Server) sendDTLSResponse(conn net.Conn, response *dns.Msg, framed bool) bool {
	if response == nil {
		return true
	}
	defer pool.DefaultMessage.Put(response)

	safeMax := config.DefaultPMTU - config.DTLSDNSOverhead - zdnsutil.DNSFramePrefixLen
	if framed {
		return zdnsutil.WriteDTLSFrame(conn, response, safeMax, config.MaxDNSMessageSize, "TLS: DTLS")
	}
	return shared.WriteBareDTLSFrame(conn, response, safeMax, config.MaxDNSMessageSize, "TLS: DTLS")
}

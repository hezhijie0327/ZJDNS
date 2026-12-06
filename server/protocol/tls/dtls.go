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
			// client still in version negotiation) was fixed upstream before
			// v3.1.3-0.20260907; re-verified 2026-09-19 with a dual-stack probe —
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
				if zdnsutil.IsTemporaryError(err) {
					if log.IsDebug() {
						log.Debugf("TLS: DTLS accept failed (temporary): %v", err)
					}
				} else {
					log.Warnf("TLS: DTLS accept failed: %v", err)
				}
				time.Sleep(config.DefaultAcceptRetryDelay)
				continue
			}
		}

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

// sendDTLSResponse packs and writes a DTLS response with 2-byte length prefix.
// Returns true to continue the connection loop, false to close the connection.
// The response is always returned to the pool (defer-protected).  The frame
// path (PMTU truncation preserving the trailing OPT per RFC 6891 §6.2.5,
// pooled frame buffer) is the shared dnsutil.WriteDTLSFrame, used by the
// DTLCP twin as well.
func (s *Server) sendDTLSResponse(conn net.Conn, response *dns.Msg) bool {
	if response == nil {
		return true
	}
	defer pool.DefaultMessage.Put(response)

	safeMax := config.DefaultPMTU - config.DTLSDNSOverhead - zdnsutil.DNSFramePrefixLen
	return zdnsutil.WriteDTLSFrame(conn, response, safeMax, config.MaxDNSMessageSize, "TLS: DTLS")
}

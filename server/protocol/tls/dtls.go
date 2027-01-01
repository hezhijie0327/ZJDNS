package tls

import (
	"context"
	"crypto/x509"
	"fmt"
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
	"github.com/pion/dtls/v4/pkg/protocol/alert"
)

// dtlsClientAuthOptions arms inbound mTLS on a DTLS listener (RFC 8446
// §4.4.2.4 over DTLS): a configured client CA bundle requires and verifies a
// client certificate.
func (s *Server) dtlsClientAuthOptions() ([]dtls.ServerOption, error) {
	if s.cfg.ClientCAFile == "" {
		return nil, nil
	}
	caPool, err := config.StdClientCAPool(s.cfg.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("load client CA file: %w", err)
	}
	log.Infof("TLS: DTLS mutual TLS enabled — client certificates required (CA: %s)", s.cfg.ClientCAFile)
	return []dtls.ServerOption{
		dtls.WithClientAuth(dtls.RequireAndVerifyClientCert),
		dtls.WithClientCAs(caPool),
	}, nil
}

// dtlsServerOptions builds the pion option set every DTLS listener serves
// through — the dedicated bind (startDTLSServer) and the shared-port demux
// (HandleDTLSFromPacketListener) alike.  The mTLS gate comes from
// dtlsClientAuthOptions: an unarmed shared path would be an mTLS bypass.
func (s *Server) dtlsServerOptions() ([]dtls.ServerOption, error) {
	clientAuth, err := s.dtlsClientAuthOptions()
	if err != nil {
		return nil, err
	}
	return append([]dtls.ServerOption{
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
	}, clientAuth...), nil
}

// startDTLSServer binds UDP sockets and starts DTLS listeners for DNS-over-DTLS.
func (s *Server) startDTLSServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", s.cfg.DTLSPort)
	if err != nil {
		return err
	}

	opts, err := s.dtlsServerOptions()
	if err != nil {
		return err
	}

	for _, addr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}

		listener, err := dtls.ListenAddr("udp", udpAddr, opts...)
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
			// LIFO: the fatal alert leaves BEFORE CloseWithLog runs — Close
			// alone sends warning-level close_notify, which RFC 8094 §3.3
			// replaces with a fatal alert once the idle timeout fires.  A
			// session that ended for another reason (peer gone, shutdown)
			// merely sends one extra datagram nobody reads.
			defer dtlsFatalIdleAlert(conn)
			// Client-name credential: the verified mTLS client
			// certificate's "{name}.{domain}" SAN/CN ("" without mTLS) —
			// DTLS has no SNI form.
			clientName := dtlsClientName(conn, s.cfg.Domain)
			shared.ServeDatagrams(conn, s.handler, &shared.DatagramConfig{
				Prefix:      "TLS",
				Name:        "DTLS",
				Meta:        &edns.RequestMeta{IsSecure: true, Protocol: config.ProtoDTLS, ClientName: clientName},
				IdleTimeout: config.DefaultDTLSIdleTimeout,
				Write:       s.sendDTLSResponse,
			})
			return nil
		})
	}
}

// dtlsClientName extracts the client-name credential from a DTLS
// connection's verified client certificate: pion reports the chain as raw
// DER (dtls.State.PeerCertificates [][]byte), so the leaf is parsed here —
// once per connection, ahead of the datagram loop.
func dtlsClientName(conn net.Conn, domain string) string {
	dc, ok := conn.(*dtls.Conn)
	if !ok {
		return ""
	}
	state, ok := dc.ConnectionState()
	if !ok || len(state.PeerCertificates) == 0 {
		return ""
	}
	leaf, err := x509.ParseCertificate(state.PeerCertificates[0])
	if err != nil {
		return ""
	}
	return zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, domain)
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

// dtlsFatalIdleAlert sends the fatal close_notify an idle DNS-over-DTLS
// session MUST carry (RFC 8094 §3.3: "the server MUST send a DTLS fatal
// alert and then destroy its DTLS state").  pion's Close() alone sends a
// warning-level close_notify — the exported Notify is a build-time patch
// (third_party/patches/dtls), pinned by TestDTLSPatchExportsNotify.
func dtlsFatalIdleAlert(conn net.Conn) {
	dc, ok := conn.(*dtls.Conn)
	if !ok {
		return
	}
	_ = dc.Notify(context.Background(), alert.Fatal, alert.CloseNotify)
}

package shared

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/internal/demux"
	"zjdns/internal/ktls"
	"zjdns/internal/log"

	zdnsutil "zjdns/internal/dnsutil"

	eTLS "gitlab.com/go-extension/tls"
)

// queueListener adapts a demux protocol queue (net.Listener) into a plain
// net.Listener.  Connections from the queue are already wrapped by the
// route function so Accept simply passes them through.
type queueListener struct {
	inner net.Listener
}

func (q *queueListener) Accept() (net.Conn, error) { return q.inner.Accept() }
func (q *queueListener) Close() error              { return q.inner.Close() }
func (q *queueListener) Addr() net.Addr            { return q.inner.Addr() }

// startTCPGroup creates a single TCP listener on the group's port and uses a
// TCP demux to route connections by record-layer protocol:
//   - TLS (first byte 0x14–0x17, version 0x03) → eTLS wrap → handler
//   - TLCP (first byte 0x16, version 0x01) → TLCP wrap → handler
//   - DNSCrypt (first byte 0x00–0x04) → DNSCrypt TCP handler (optional)
//
// The TLS handler is either DOHHandler (HTTP-level, port 443) or
// DOTHandler (raw listener, port 853).  Similarly for TLCP: DOHTLCP
// (HTTP-level) or DOTTLCP (raw listener).
func (m *Mux) startTCPGroup(g *TCPGroup) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", g.Port)
	if err != nil {
		return fmt.Errorf("resolve bind addrs: %w", err)
	}

	// Build the route map; DNSCrypt and TLCP are optional.  Registering a
	// route without a consumer parks TLCP-shaped connections in the demux
	// queue (≤64 fds) until shutdown — an unregistered protocol closes its
	// connection immediately instead.
	routes := map[string]func(net.Conn) net.Conn{
		demux.ProtoTLS: func(c net.Conn) net.Conn {
			return c // eTLS.NewListener below handles the handshake
		},
	}
	if g.DOHTLCP != nil || g.DOTTLCP != nil {
		tlcpProtos := g.TLCPNextProtos
		if len(tlcpProtos) == 0 {
			tlcpProtos = g.NextProtos
		}
		routes[demux.ProtoTLCP] = func(c net.Conn) net.Conn {
			return g.WrapConn(c, tlcpProtos)
		}
	}
	if g.ServeDNSCryptTCP != nil {
		routes[demux.ProtoDNSCrypt] = func(c net.Conn) net.Conn {
			return c // sniffed bytes stay queued (peek) or replay by wrapper — DNSCrypt reads from byte 0
		}
	}

	for _, addr := range addrs {
		rawListener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP listen on %s: %w", addr, err)
		}

		d := demux.NewTCPDemux(demux.TCPConfig{
			Inner: &zdnsutil.TCPKeepAliveListener{
				Listener:        rawListener,
				KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod,
			},
			Routes:           routes,
			SniffConcurrency: config.DefaultServerGoroutineLimit,
		})

		rt := &tcpRuntime{cfg: g, demux: d}

		m.mu.Lock()
		m.tcpRuntimes = append(m.tcpRuntimes, rt)
		m.mu.Unlock()

		// TLS side: eTLS.NewListener → handler.  The demux sniffs
		// non-destructively on Linux/FreeBSD, so eTLS sits directly on the
		// raw *net.TCPConn and kernel TLS offload works.
		tlsListener := d.Listener(demux.ProtoTLS)
		if tlsListener != nil {
			tlsConfig := g.TLSCfg.Clone()
			tlsConfig.NextProtos = g.NextProtos
			tlsConfig.GetConfigForClient = sharedTLSConfigForClient(g.TLSCfg, g.NextProtos)

			if g.DOHHandler != nil {
				// HTTP-level: eTLS directly on the demux conn; the admission
				// cap sits ABOVE the TLS layer — a wrapping cap below eTLS
				// would break the *net.TCPConn requirement and silently
				// disable KTLS, and a cap above without interface forwarding
				// would serve TLS bytes as plain HTTP (ktls.NewLimitListener
				// forwards ConnectionState/HandshakeContext to net/http).
				httpsListener := ktls.NewLimitListener(ktls.NewListener(tlsListener, tlsConfig), config.DefaultServerGoroutineLimit)

				dohSrv := &http.Server{
					Handler: g.DOHHandler,
					// ReadTimeout bounds the POST body (IdleTimeout does not
					// apply mid-request); MaxHeaderBytes admits the widest
					// legal RFC 8484 §4.1 GET while capping header floods.
					ReadTimeout:       config.DefaultHTTPReadTimeout,
					ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
					WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
					IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
					MaxHeaderBytes:    config.DefaultHTTPMaxHeaderBytes,
				}
				rt.dohSrv = dohSrv

				capturedSrv := dohSrv
				capturedLn := httpsListener
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoH (TLS) server")
					if err := capturedSrv.Serve(capturedLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("SERVER: shared-port DoH (TLS) serve failed: %v", err)
					}
					return nil
				})
			} else if g.DOTHandler != nil {
				// Raw listener: eTLS directly on the demux conn.  No
				// conn-wrapping admission cap here — the DoT accept loop's
				// errgroup already bounds concurrent handlers (same as the
				// dedicated DoT listener), and a wrapper under eTLS would
				// silently disable KTLS.
				dotListener := eTLS.NewListener(tlsListener, tlsConfig)

				capturedLn := dotListener
				capturedHandler := g.DOTHandler
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoT (TLS) server")
					if err := capturedHandler(capturedLn); err != nil {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("SERVER: shared-port DoT (TLS) serve failed: %v", err)
					}
					return nil
				})
			}
		}

		// TLCP side: queueListener → handler.
		tlcpQueue := d.Listener(demux.ProtoTLCP)
		if tlcpQueue != nil {
			ql := &queueListener{inner: tlcpQueue}

			if g.DOHTLCP != nil {
				// HTTP-level: http.Server.
				tlcpSrv := &http.Server{
					Handler:           g.DOHTLCP,
					ConnContext:       g.DOHConnContext,
					ReadTimeout:       config.DefaultHTTPReadTimeout,
					ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
					WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
					IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
					MaxHeaderBytes:    config.DefaultHTTPMaxHeaderBytes,
					TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
				}
				rt.tlcpSrv = tlcpSrv

				capturedTLCP := tlcpSrv
				capturedTLCPln := ql
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoH (TLCP) server")
					if err := capturedTLCP.Serve(capturedTLCPln); err != nil && !errors.Is(err, http.ErrServerClosed) {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("SERVER: shared-port DoH (TLCP) serve failed: %v", err)
					}
					return nil
				})
			} else if g.DOTTLCP != nil {
				// Raw listener.
				rt.tlcpLn = ql

				capturedQL := ql
				capturedHandler := g.DOTTLCP
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoT (TLCP) server")
					capturedHandler(capturedQL)
					return nil
				})
			}
		}

		// DNSCrypt side: accept loop dispatching to ServeDNSCryptTCP —
		// bounded like every other TCP path: each conn takes a slot from the
		// semaphore (one-transaction-per-connection, ≤2s drain each), and at
		// cap the accept loop blocks, queueing connections in the demux
		// (plain-TCP LimitListener semantics).
		dnscryptQueue := d.Listener(demux.ProtoDNSCrypt)
		if dnscryptQueue != nil {
			ql := &queueListener{inner: dnscryptQueue}
			capturedQL := ql
			capturedHandler := g.ServeDNSCryptTCP
			handlerSem := make(chan struct{}, config.DefaultServerGoroutineLimit)
			m.host.Go(func() error {
				defer zdnsutil.HandlePanic("Shared DNSCrypt TCP server")
				var acceptStreak zdnsutil.AcceptStreak
				for {
					conn, err := capturedQL.Accept()
					if err != nil {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						// Same discipline as the standalone DNSCrypt TCP
						// listener: log and back off — a silent return kills
						// DNSCrypt-on-shared-port until restart, and a tight
						// continue spins the CPU on a persistent error.
						acceptStreak.Failure("DNSCRYPT", "shared-port DNSCrypt TCP accept", err)
						select {
						case <-time.After(config.DefaultAcceptRetryDelay):
						case <-m.host.Ctx().Done():
							return nil
						}
						continue
					}
					acceptStreak.Success()
					capturedConn := conn
					select {
					case handlerSem <- struct{}{}:
					case <-m.host.Ctx().Done():
						_ = capturedConn.Close()
						return nil
					}
					m.host.Go(func() error {
						defer func() { <-handlerSem }()
						capturedHandler(m.host.Ctx(), capturedConn)
						return nil
					})
				}
			})
		}
	}

	// Build a log label reflecting the active protocol combination.
	protos := "no protocols configured"
	var parts []string
	if g.DOHHandler != nil || g.DOTHandler != nil {
		parts = append(parts, "DoT")
		if g.DOHHandler != nil {
			parts[0] = "DoH"
		}
	}
	if g.DOHTLCP != nil || g.DOTTLCP != nil {
		parts = append(parts, "HTTPoverTLCP")
		if g.DOTTLCP != nil && g.DOHTLCP == nil {
			parts[len(parts)-1] = "DoT(TLCP)"
		}
	}
	if g.ServeDNSCryptTCP != nil {
		parts = append(parts, "DNSCrypt")
	}
	if len(parts) > 0 {
		protos = strings.Join(parts, ", ")
	}
	log.Infof("SHARED: %s server started on %v", protos, addrs)
	return nil
}

// curvesToUint16 narrows the hello's curve IDs for the JA3 string (the
// dedicated path's clientHelloJA3 does the same conversion).
func curvesToUint16(curves []eTLS.CurveID) []uint16 {
	out := make([]uint16, len(curves))
	for i, c := range curves {
		out[i] = uint16(c)
	}
	return out
}

// sharedTLSConfigForClient returns a GetConfigForClient callback for the
// shared-port TLS side.  It mirrors the TLS server's getConfigForClient
// pattern: clone the base config, scope NextProtos, and log the handshake.
func sharedTLSConfigForClient(baseCfg *eTLS.Config, nextProtos []string) func(*eTLS.ClientHelloInfo) (*eTLS.Config, error) {
	return func(info *eTLS.ClientHelloInfo) (*eTLS.Config, error) {
		if log.IsDebug() {
			sni := info.ServerName
			if sni == "" {
				sni = "(empty)"
			}
			log.Debugf("TLS: ClientHello from %s, SNI=%s, supported curves=%d", info.Conn.RemoteAddr().String(), sni, len(info.SupportedCurves))
		}
		cfg := baseCfg.Clone()
		cfg.NextProtos = nextProtos
		cfg.VerifyConnection = func(cs eTLS.ConnectionState) error {
			if log.IsDebug() {
				zdnsutil.LogHandshake(&zdnsutil.HandshakeInfo{
					Role:       "TLS",
					Direction:  "handshake from",
					RemoteAddr: info.Conn.RemoteAddr().String(),
					Version:    cs.Version,
					Cipher:     eTLS.CipherSuiteName(cs.CipherSuite),
					Group:      cs.CurveID.String(),
					Resumed:    cs.DidResume,
					// The hello's lists are still in hand here — the JA3
					// string reads a client's TLS library off the wire order
					// (same field the dedicated path logs).
					JA3: zdnsutil.JA3(zdnsutil.MaxUint16(info.SupportedVersions), info.CipherSuites, info.Extensions,
						curvesToUint16(info.SupportedCurves), info.SupportedPoints),
				})
			}
			return nil
		}
		return cfg, nil
	}
}

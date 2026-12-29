// Listener adapters: the assembly layer wraps each protocol server in the
// uniform protocol.Listener lifecycle (name, blocking Start, ordered
// Shutdown), preserving every branch's exact start/shutdown semantics —
// the dnscrypt three-state mode is decided here at construction (once),
// the pprof listener is non-fatal, and each shutdown closure carries its
// own timeout and log discipline.

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/server/protocol"

	"codeberg.org/miekg/dns"
	"golang.org/x/sync/errgroup"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
)

// listenerAdapter binds a name to start/shutdown closures — the uniform
// lifecycle the Supervisor runs, with each protocol's quirks sealed inside
// the closures.
type listenerAdapter struct {
	name     string
	start    func(ctx context.Context) error
	shutdown func(ctx context.Context) error
}

// shutdownPriority is the teardown precedence: the shared-port manager
// MUST close before the TLS/TLCP servers (on a shared UDP port the DoQ/
// DoH3 quic-go transports read from the Mux quicPacketConn wrappers,
// and Transport.Close waits for those read loops — running Mux.Shutdown
// after the TLS shutdown deadlocked the whole server whenever DNSCrypt
// shared a UDP port with DoH3).
var shutdownPriority = []string{
	"plain", "shared", "tls", "odoh", "json", "dnscrypt", "pprof", "tlcp",
}

func (l listenerAdapter) Name() string                       { return l.name }
func (l listenerAdapter) Start(ctx context.Context) error    { return l.start(ctx) }
func (l listenerAdapter) Shutdown(ctx context.Context) error { return l.shutdown(ctx) }

// buildListeners assembles the listener set in start order.  s.tls /
// s.tlcpServer / s.dnscryptServer / s.sharedManager / s.plain /
// s.pprofServers / s.odohStandalone / s.jsonStandalone must already be
// built (initProtocolListeners); dc is the dnscrypt demux participation
// decided there.
func (s *Server) buildListeners(dc dnsCryptWiring) []protocol.Listener {
	var listeners []protocol.Listener

	// ── plain ───────────────────────────────────────────────────────────
	if s.plain != nil {
		udpHandler := dns.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) { s.handleDNSRequest(w, r) })
		tcpHandler := s.handler
		listeners = append(listeners, listenerAdapter{
			name: "plain",
			start: func(ctx context.Context) error {
				g, gctx := errgroup.WithContext(ctx)
				if err := s.plain.Start(g, gctx, udpHandler, tcpHandler); err != nil {
					return err
				}
				return waitGroupOrContext(ctx, g, "plain listener")
			},
			shutdown: func(ctx context.Context) error {
				s.plain.Shutdown(ctx)
				return nil
			},
		})
	}

	// ── shared port manager ─────────────────────────────────────────────
	if s.sharedManager != nil {
		listeners = append(listeners, listenerAdapter{
			name: "shared",
			start: func(ctx context.Context) error {
				if err := s.sharedManager.Start(); err != nil {
					return fmt.Errorf("shared port startup: %w", err)
				}
				<-ctx.Done()
				return nil
			},
			shutdown: func(context.Context) error {
				s.sharedManager.Shutdown()
				return nil
			},
		})
	}

	// ── tls family (DoT/DoQ/DoH/DoH3/DTLS + ODoH standalone) ───────────
	if s.tls != nil {
		listeners = append(listeners, listenerAdapter{
			name: "tls",
			start: func(ctx context.Context) error {
				errCh := make(chan error, 1)
				go func() {
					defer zdnsutil.HandlePanic("Secure DNS server")
					errCh <- s.tls.Start()
				}()
				select {
				case err := <-errCh:
					if err != nil {
						return fmt.Errorf("secure DNS startup: %w", err)
					}
					<-ctx.Done()
				case <-ctx.Done():
				}
				return nil
			},
			shutdown: func(context.Context) error {
				if err := s.tls.Shutdown(); err != nil {
					log.Errorf("TLS: server shutdown failed: %v", err)
				}
				return nil
			},
		})
	}

	// ── odoh standalone (first-class TLS-family listener) ───────────────
	if s.odohStandalone != nil {
		listeners = append(listeners, s.odohStandalone)
	}

	// ── json standalone (the JSON API's dedicated TLS listener) ─────────
	if s.jsonStandalone != nil {
		listeners = append(listeners, s.jsonStandalone)
	}

	// ── dnscrypt (three states, decided once at assembly) ───────────────
	if s.dnscryptServer != nil {
		s.dnscryptServer.SetHandler(s)
		var start func(ctx context.Context) error
		switch {
		case dc.udpSharedOnly():
			// UDP-shared without the HTTPS TCP group: the Manager serves
			// the UDP side; bind a TCP-only listener here.
			start = func(ctx context.Context) error {
				s.dnscryptServer.StartBackground()
				errCh := make(chan error, 1)
				go func() {
					defer zdnsutil.HandlePanic("DNSCrypt TCP server")
					errCh <- s.dnscryptServer.StartTCPOnly(s)
				}()
				select {
				case err := <-errCh:
					if err != nil {
						return fmt.Errorf("DNSCrypt TCP startup: %w", err)
					}
					<-ctx.Done()
				case <-ctx.Done():
				}
				return nil
			}
		case dc.tcpSharedOnly():
			// TCP-shared without a UDP partner: the Manager serves the TCP
			// side; bind a UDP-only listener here — a standalone UDP bind
			// never conflicts with the shared TCP group, and without it the
			// protocol's primary datagram transport stays unbound.
			start = func(ctx context.Context) error {
				s.dnscryptServer.StartBackground()
				errCh := make(chan error, 1)
				go func() {
					defer zdnsutil.HandlePanic("DNSCrypt UDP server")
					errCh <- s.dnscryptServer.StartUDPOnly(s)
				}()
				select {
				case err := <-errCh:
					if err != nil {
						return fmt.Errorf("DNSCrypt UDP startup: %w", err)
					}
					<-ctx.Done()
				case <-ctx.Done():
				}
				return nil
			}
		case dc.anyShared():
			// Shared-port mode with both sides owned by the Manager: only
			// start the key renewal loop.
			start = func(ctx context.Context) error {
				s.dnscryptServer.StartBackground()
				<-ctx.Done()
				return nil
			}
		default:
			start = func(ctx context.Context) error {
				errCh := make(chan error, 1)
				go func() {
					defer zdnsutil.HandlePanic("DNSCrypt server")
					errCh <- s.dnscryptServer.Start(s)
				}()
				select {
				case err := <-errCh:
					if err != nil {
						return fmt.Errorf("DNSCrypt startup: %w", err)
					}
					<-ctx.Done()
				case <-ctx.Done():
				}
				return nil
			}
		}
		listeners = append(listeners, listenerAdapter{
			name:  "dnscrypt",
			start: start,
			shutdown: func(context.Context) error {
				ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
				defer cancel()
				if err := s.dnscryptServer.Shutdown(ctx); err != nil {
					// ErrServerNotStarted is benign: a signal can arrive
					// between New() and listener start.
					if errors.Is(err, dnscryptcrypto.ErrServerNotStarted) {
						log.Debugf("DNSCRYPT: server not started, skipping shutdown")
					} else {
						log.Errorf("DNSCRYPT: shutdown failed: %v", err)
					}
				} else {
					log.Infof("DNSCRYPT: server shut down successfully")
				}
				return nil
			},
		})
	}

	// ── pprof (non-fatal diagnostics listener) ──────────────────────────
	if len(s.pprofServers) > 0 {
		// Aggregated one-line startup log, matching the protocol listeners
		// (PLAIN/DNSCRYPT print all bound addresses in a single line).
		addrs := make([]string, 0, len(s.pprofServers))
		for _, p := range s.pprofServers {
			addrs = append(addrs, p.Addr)
		}
		log.Infof("PPROF: pprof server started on %s", strings.Join(addrs, " "))
		listeners = append(listeners, listenerAdapter{
			name: "pprof",
			start: func(ctx context.Context) error {
				for _, p := range s.pprofServers {
					go func(p *http.Server) {
						defer zdnsutil.HandlePanic("pprof server")
						err := p.ListenAndServe()
						if err != nil && err != http.ErrServerClosed {
							// Optional diagnostics listener: a bind failure
							// (port in use) must not take the DNS server
							// down — log and keep serving.
							log.Warnf("PPROF: pprof listener on %s failed: %v", p.Addr, err)
						}
					}(p)
				}
				<-ctx.Done()
				return nil
			},
			shutdown: func(context.Context) error {
				for _, p := range s.pprofServers {
					ctx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
					if err := p.Shutdown(ctx); err != nil {
						log.Errorf("PPROF: pprof server shutdown failed: %v", err)
					}
					cancel()
				}
				return nil
			},
		})
	}

	// ── tlcp family ─────────────────────────────────────────────────────
	if s.tlcpServer != nil {
		listeners = append(listeners, listenerAdapter{
			name: "tlcp",
			start: func(ctx context.Context) error {
				errCh := make(chan error, 1)
				go func() {
					defer zdnsutil.HandlePanic("TLCP server")
					errCh <- s.tlcpServer.Start(s)
				}()
				select {
				case err := <-errCh:
					if err != nil {
						return fmt.Errorf("TLCP startup: %w", err)
					}
					<-ctx.Done()
				case <-ctx.Done():
				}
				return nil
			},
			shutdown: func(context.Context) error {
				if err := s.tlcpServer.Shutdown(); err != nil {
					log.Errorf("TLCP: shutdown failed: %v", err)
				} else {
					log.Infof("TLCP: server shut down successfully")
				}
				return nil
			},
		})
	}

	return listeners
}

// waitGroupOrContext surfaces the group's first error, or returns nil when
// the context ends first (the supervisor's cancel signal).
func waitGroupOrContext(ctx context.Context, g interface{ Wait() error }, name string) error {
	errCh := make(chan error, 1)
	go func() {
		defer zdnsutil.HandlePanic(name)
		errCh <- g.Wait()
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		return nil
	}
}

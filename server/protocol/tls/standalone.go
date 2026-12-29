// StandaloneHTTPS is a dedicated eTLS listener serving one injected
// http.Handler on its own port — the standalone form of a service that
// otherwise rides the DoH handler (the ODoH TLS family, the JSON API).  The
// wiring builds it from the tls server's DoH-grade eTLS config; the
// mechanics mirror the DoH listener (TCP keepalive, ktls, goroutine cap,
// net/http h2).

package tls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"

	eTLS "gitlab.com/go-extension/tls"
	"golang.org/x/sync/errgroup"
)

// StandaloneHTTPS serves one handler on a dedicated eTLS listener.
type StandaloneHTTPS struct {
	name      string // listener registry name (the Supervisor's priority key)
	label     string // log and error identity ("ODoH", "JSON API")
	port      string
	handler   http.Handler
	tlsConfig *eTLS.Config

	ctx    context.Context
	cancel context.CancelCauseFunc

	mu        sync.Mutex
	listeners []net.Listener
	servers   []*http.Server
}

// NewStandaloneHTTPS assembles the listener: the registry name, the log
// label, the port, the service's handler, and the DoH-grade TLS config
// cloned by the tls server (NextProtos h2/http-1.1 + handshake logging).
func NewStandaloneHTTPS(name, label, port string, handler http.Handler, tlsConfig *eTLS.Config) *StandaloneHTTPS {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &StandaloneHTTPS{
		name:      name,
		label:     label,
		port:      port,
		handler:   handler,
		tlsConfig: tlsConfig,
		ctx:       ctx,
		cancel:    cancel,
	}
}

// Name returns the listener registry name.
func (s *StandaloneHTTPS) Name() string { return s.name }

// Start binds the eTLS listeners and serves until the lifecycle context or
// Shutdown ends them.  A partial bind failure closes what was bound and
// fails the start.
func (s *StandaloneHTTPS) Start(ctx context.Context) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.port)
	if err != nil {
		return fmt.Errorf("%s address resolution: %w", s.label, err)
	}
	g, gctx := errgroup.WithContext(ctx)
	var listeners []net.Listener
	var servers []*http.Server
	for _, addr := range addrs {
		listener, lerr := net.Listen("tcp", addr)
		if lerr != nil {
			for _, bound := range listeners {
				_ = bound.Close()
			}
			return fmt.Errorf("TCP listen on %s: %w", addr, lerr)
		}
		kept := &zdnsutil.TCPKeepAliveListener{Listener: listener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}
		// Same cap placement as the DoH listener: above the eTLS layer so
		// kernel TLS still installs (see startDOHServer).
		secure := ktls.NewLimitListener(ktls.NewListener(kept, s.tlsConfig), config.DefaultServerGoroutineLimit)
		srv := &http.Server{
			Handler: s.handler,
			// ReadTimeout bounds slow request bodies (IdleTimeout does not
			// apply mid-request); MaxHeaderBytes caps header floods while
			// admitting every legal request the service takes (a 64 KiB
			// ODoH POST body + headers, a GET with a padded query string).
			ReadTimeout:       config.DefaultHTTPReadTimeout,
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
			MaxHeaderBytes:    config.DefaultHTTPMaxHeaderBytes,
		}
		listeners = append(listeners, secure)
		servers = append(servers, srv)
	}
	s.mu.Lock()
	s.listeners, s.servers = listeners, servers
	s.mu.Unlock()
	for i := range servers {
		srv, ln := servers[i], listeners[i]
		g.Go(func() error {
			defer zdnsutil.HandlePanic(s.label + " server")
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && gctx.Err() == nil {
				log.Warnf("TLS: %s serve failed: %v", s.label, err)
			}
			return nil
		})
	}
	log.Infof("TLS: %s server started on %v", s.label, addrs)
	select {
	case <-ctx.Done():
	case <-s.ctx.Done():
	}
	return nil
}

// Shutdown drains the HTTP servers and closes the listeners.
func (s *StandaloneHTTPS) Shutdown(_ context.Context) error {
	s.cancel(errors.New(s.label + " server shutdown"))
	s.mu.Lock()
	listeners := append([]net.Listener(nil), s.listeners...)
	servers := append([]*http.Server(nil), s.servers...)
	s.mu.Unlock()
	for _, srv := range servers {
		drainCtx, cancel := context.WithTimeout(context.Background(), config.DefaultShutdownTimeout)
		_ = srv.Shutdown(drainCtx)
		cancel()
	}
	for _, l := range listeners {
		zdnsutil.CloseWithLog(l, s.label+" server", "TLS")
	}
	log.Infof("TLS: %s server shut down", s.label)
	return nil
}

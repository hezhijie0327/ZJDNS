// The standalone ODoH TLS listener: the TLS family's first-class Listener
// for when the family does not ride a DoH listener (validation makes the
// standalone entry and an odoh rider on https mutually exclusive — one
// serving site).  The wiring builds it from the tls server's DoH-grade
// eTLS config and this service's StandaloneHandler; the mechanics mirror
// the DoH listener (TCP keepalive, ktls, goroutine cap, net/http h2).

package odoh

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

// Standalone serves the ODoH TLS family on a dedicated eTLS listener.
type Standalone struct {
	port      string
	handler   http.Handler
	tlsConfig *eTLS.Config

	ctx    context.Context
	cancel context.CancelCauseFunc

	mu        sync.Mutex
	listeners []net.Listener
	servers   []*http.Server
}

// NewStandalone assembles the listener: port, the service's standalone
// handler, and the DoH-grade TLS config cloned by the tls server
// (NextProtos h2/http-1.1 + handshake logging).
func NewStandalone(port string, handler http.Handler, tlsConfig *eTLS.Config) *Standalone {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &Standalone{
		port:      port,
		handler:   handler,
		tlsConfig: tlsConfig,
		ctx:       ctx,
		cancel:    cancel,
	}
}

// Name returns the listener registry name.
func (s *Standalone) Name() string { return "odoh" }

// Start binds the eTLS listeners and serves until the lifecycle context or
// Shutdown ends them.  A partial bind failure closes what was bound and
// fails the start.
func (s *Standalone) Start(ctx context.Context) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.port)
	if err != nil {
		return fmt.Errorf("ODoH address resolution: %w", err)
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
		// kernel TLS still installs (see the tls server's startDOHServer).
		secure := ktls.NewLimitListener(ktls.NewListener(kept, s.tlsConfig), config.DefaultServerGoroutineLimit)
		srv := &http.Server{
			Handler: s.handler,
			// ReadTimeout bounds slow request bodies (IdleTimeout does not
			// apply mid-request); MaxHeaderBytes caps header floods while
			// admitting every legal ODoH POST (64 KiB body + headers).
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
			defer zdnsutil.HandlePanic("ODoH server")
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && gctx.Err() == nil {
				log.Warnf("TLS: ODoH serve failed: %v", err)
			}
			return nil
		})
	}
	log.Infof("TLS: ODoH server started on %v", addrs)
	select {
	case <-ctx.Done():
	case <-s.ctx.Done():
	}
	return nil
}

// Shutdown drains the HTTP servers and closes the listeners.
func (s *Standalone) Shutdown(_ context.Context) error {
	s.cancel(errors.New("ODoH server shutdown"))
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
		zdnsutil.CloseWithLog(l, "ODoH server", "TLS")
	}
	log.Infof("TLS: ODoH server shut down")
	return nil
}

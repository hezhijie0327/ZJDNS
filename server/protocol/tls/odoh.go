// The standalone oDoH TLS listener (the TLS family without a DoH listener
// on its port): a transport concern — eTLS + ktls + net/http — whose
// handler lives in the injected odoh.Service.  When the family rides the
// DoH listener instead, this listener is not started.

package tls

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
)

// startODoHServer starts the dedicated-port oDoH server for the TLS family.
// It shares the DoH listener stack (eTLS + ktls + net/http h2) and its
// lifecycle bookkeeping: listeners and http.Servers append to the same
// slices, so Shutdown and closeListeners cover oDoH without extra wiring.
func (s *Server) startODoHServer(port string) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", port)
	if err != nil {
		return fmt.Errorf("oDoH address resolution: %w", err)
	}

	for _, addr := range addrs {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP listen on %s: %w", addr, err)
		}

		rawListener := &debugListener{Listener: &zdnsutil.TCPKeepAliveListener{Listener: listener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}, name: "oDoH"}

		tlsConfig := s.tlsConfig.Clone()
		tlsConfig.NextProtos = config.NextProtoDOH
		tlsConfig.GetConfigForClient = s.getConfigForClient(config.NextProtoDOH)

		// Same cap placement as the DoH listener: above the eTLS layer so
		// kernel TLS still installs (see startDOHServer).
		odohListener := ktls.NewLimitListener(ktls.NewListener(rawListener, tlsConfig), config.DefaultServerGoroutineLimit)
		s.listenerMu.Lock()
		s.httpsListeners = append(s.httpsListeners, odohListener)
		s.listenerMu.Unlock()

		odohSrv := &http.Server{
			Handler:           s.cfg.ODOH.StandaloneHandler(),
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
		}
		s.listenerMu.Lock()
		s.dohServers = append(s.dohServers, odohSrv)
		s.listenerMu.Unlock()

		capturedSrv := odohSrv
		capturedListener := odohListener
		s.groups.doh.Go(func() error {
			defer zdnsutil.HandlePanic("oDoH server")
			if err := capturedSrv.Serve(capturedListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				if s.ctx.Err() != nil {
					return nil
				}
				log.Warnf("TLS: oDoH serve failed: %v", err)
			}
			return nil
		})
	}
	if st := s.cfg.ODOH.TLS(); st.Enabled {
		log.Infof("TLS: oDoH server started on %v (mode %s, target %s)", addrs, st.Mode, st.TargetPath)
	}
	return nil
}

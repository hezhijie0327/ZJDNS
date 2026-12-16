package server

import (
	"net/http"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
)

// initPprof starts the optional pprof HTTP listener on all interfaces.
func (s *Server) initPprof(cfg *config.ServerConfig) {
	if cfg.Server.Pprof == "" {
		return
	}
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", cfg.Server.Pprof)
	if err != nil {
		log.Warnf("PPROF: skipping — no available bind address for port %s: %v", cfg.Server.Pprof, err)
		return
	}
	s.pprofServers = make([]*http.Server, 0, len(addrs))
	for _, addr := range addrs {
		s.pprofServers = append(s.pprofServers, &http.Server{
			Addr:              addr,
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			ReadTimeout:       0,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
			MaxHeaderBytes:    config.DefaultHTTPMaxHeaderBytes,
			// net/http/pprof's init registers /debug/pprof/ here; without a
			// handler every pprof path would 404.
			Handler: http.DefaultServeMux,
		})
	}
}

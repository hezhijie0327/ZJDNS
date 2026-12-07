// Oblivious DoH (RFC 9230) listener: a dedicated-port HTTPS server serving
// the target query endpoint (decrypt→resolve→encrypt), the relay forwarding
// endpoint (/proxy — ciphertext-in/ciphertext-out), and the well-known key
// config endpoint (/.well-known/odohconfigs).

package tls

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
	"zjdns/internal/odoh"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// startODoHServer starts the dedicated-port oDoH server for the TLS family.
// It shares the DoH listener stack (eTLS + ktls + net/http h2) and its
// lifecycle bookkeeping: listeners and http.Servers append to the same
// slices, so Shutdown and closeListeners cover oDoH without extra wiring.
func (s *Server) startODoHServer(f *odohFamily) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", f.port)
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
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveODoH(w, r, f) }),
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
	log.Infof("TLS: oDoH server started on %v (mode %s, target %s)", addrs, f.mode, f.targetPath)
	return nil
}

// serveODoH routes oDoH HTTP requests by path: the target query endpoint,
// the relay forwarding endpoint, and the well-known key config endpoint —
// all within family f's path space.
func (s *Server) serveODoH(w http.ResponseWriter, r *http.Request, f *odohFamily) {
	switch r.URL.Path {
	case f.targetPath:
		if s.odohTargetRing() == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHQuery(w, r, f)
	case f.relayPath:
		if f.relayClient == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHRelay(w, r, f)
	case f.configsPath:
		if s.odohConfigs == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHConfigs(w, r)
	default:
		http.NotFound(w, r)
	}
}

// routeODOH serves r with family f's oDoH handlers when it is an oDoH
// request and reports whether it did: the key-config and relay endpoints by
// path, the target endpoint by media type — that path may be the DoH
// endpoint too, and RFC 9230 §4.1 names the media type where the path
// cannot tell them apart.
func (s *Server) routeODOH(w http.ResponseWriter, r *http.Request, f *odohFamily) bool {
	switch r.URL.Path {
	case f.configsPath, f.relayPath:
		s.serveODoH(w, r, f)
		return true
	case f.targetPath:
		if odoh.IsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
			s.serveODoH(w, r, f)
			return true
		}
	}
	return false
}

// ODoHTLCPRouter wraps next — the DoH-TLCP handler — so that oDoH requests
// are served by the odoh_tlcp family's handlers instead.  The server wiring
// applies it to the HTTP-over-TLCP DoH handler; the TLS/QUIC families route
// inside ServeHTTP.
func (s *Server) ODoHTLCPRouter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.odohTLCP == nil || !s.routeODOH(w, r, s.odohTLCP) {
			next.ServeHTTP(w, r)
		}
	})
}

// serveODoHConfigs publishes the ObliviousDoHConfigs blob clients fetch for
// key discovery (RFC 9230 §5 — the discovery mechanism itself is out of
// scope there; routedns clients GET this exact path).
func (s *Server) serveODoHConfigs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", config.MimeTypeODOHConfigs)
	w.Header().Set("Cache-Control", config.ODoHConfigsCacheControl)
	//nolint:gosec // G705: HPKE key-config wire format, not user-facing HTML
	_, _ = w.Write(s.odohConfigBlob())
}

// odohConfigBlob returns the published ObliviousDoHConfigs: the rotator's
// current blob when rotation is on, the static one otherwise.
func (s *Server) odohConfigBlob() []byte {
	if s.odohRotator != nil {
		return s.odohRotator.Configs()
	}
	return s.odohConfigs
}

// odohTargetRing returns the decryptable key ring: the rotator's (current
// plus retired within overlap) when rotation is on, the static ring
// otherwise.  nil outside target/dual mode.
func (s *Server) odohTargetRing() *odoh.KeyRing {
	if s.odohRotator != nil {
		return s.odohRotator.Ring()
	}
	return s.odohKeys
}

// serveODoHQuery handles an oDoH target exchange: validate the HTTP envelope
// (RFC 9230 §4.1), decrypt the query, resolve it through the middleware
// chain, and encrypt the answer under the query's HPKE context (§8).  DNS
// failures (SERVFAIL etc.) stay inside the encrypted 2xx body, mirroring DoH.
func (s *Server) serveODoHQuery(w http.ResponseWriter, r *http.Request, f *odohFamily) {
	if s == nil || s.handler == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "only POST is allowed", http.StatusMethodNotAllowed)
		return
	}
	// RFC 9230 §4.1: the target validates the oDoH media type strictly —
	// case and parameters tolerated, suffix extensions rejected.
	if ct := r.Header.Get("Content-Type"); !odoh.IsMediaType(ct, config.MimeTypeODOH) {
		http.Error(w, "only contentType oblivious-dns-message allowed", http.StatusUnsupportedMediaType)
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		http.Error(w, "query body too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg, err := odoh.ParseMessage(raw)
	if err != nil {
		http.Error(w, "error while parsing oblivious query", http.StatusBadRequest)
		return
	}
	plain, rctx, err := odoh.OpenQuery(msg, s.odohTargetRing())
	if errors.Is(err, odoh.ErrUnknownKeyID) {
		// RFC 9230 §8 step 1: unknown key_id is an authorization failure.
		http.Error(w, "unknown key id", http.StatusUnauthorized)
		return
	}
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH decrypt failed from %s: %v", r.RemoteAddr, err)
		}
		http.Error(w, "error while decrypting oblivious query", http.StatusBadRequest)
		return
	}
	// The fork-style Msg.Data carries the 2-byte length prefix — rebuild it
	// around the bare oDoH plaintext before Unpack (same convention as the
	// TCP frame path).
	req := new(dns.Msg)
	req.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(plain.DNSMessage))), plain.DNSMessage...) //nolint:gosec // G115: RFC 9230 plaintext length is uint16-bounded
	if err := req.Unpack(); err != nil {
		http.Error(w, "unpacking oblivious query failed", http.StatusBadRequest)
		return
	}
	if len(req.Question) == 0 {
		http.Error(w, "no question in query", http.StatusBadRequest)
		return
	}

	clientIP := zdnsutil.ClientIPFromRequest(r.RemoteAddr, s.trustedProxies, r.Header)
	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, IsSecure: true, Protocol: f.proto})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response != nil {
		defer pool.DefaultMessage.Put(response)
	}
	if response == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	// Pre-packed cache-hit wires are served verbatim — Pack would
	// re-serialize the nil RR sections into a header-only wire.
	if len(response.Data) == 0 {
		if err := response.Pack(); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
	}

	rmsg, err := rctx.SealResponse(response.Data[dns.MsgPrefixSize:])
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH seal response failed for %s: %v", r.URL.String(), err)
		}
		http.Error(w, "failed to encrypt oblivious response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", config.MimeTypeODOH)
	// Encrypted with ephemeral key material — no intermediary may cache it
	// (RFC 9230 §4.1).
	w.Header().Set("Cache-Control", "no-store")
	//nolint:gosec // G705: oDoH wire format, not user-facing HTML
	_, _ = w.Write(rmsg.Marshal())
}

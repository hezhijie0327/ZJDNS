package tls

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnshttp"
)

// startDOHServer starts the dedicated-port DoH server.  Go 1.27 net/http
// accepts the eTLS backend directly: the ktls listener hands it conns whose
// ConnectionState is stdlib-compatible, http.Server drives the handshake and
// dispatches ALPN-negotiated h2 itself.
func (s *Server) startDOHServer(port string) error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", port)
	if err != nil {
		return fmt.Errorf("DoH address resolution: %w", err)
	}

	for _, addr := range addrs {
		listener, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("TCP listen on %s: %w", addr, err)
		}

		rawListener := &debugListener{Listener: &zdnsutil.TCPKeepAliveListener{Listener: listener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}, name: "DoH"}

		tlsConfig := s.tlsConfig.Clone()
		tlsConfig.NextProtos = config.NextProtoDOH
		tlsConfig.GetConfigForClient = s.getConfigForClient(config.NextProtoDOH)

		// http.Server spawns its own per-connection goroutines (not through
		// serverGroup) — cap concurrent connections at the listener instead.
		// The cap sits ABOVE the eTLS layer (ktls.NewLimitListener): eTLS
		// installs kernel TLS only when it sits directly on the raw
		// *net.TCPConn, and the limit conn forwards ConnectionState /
		// HandshakeContext so http.Server still drives the handshake itself.
		httpsListener := ktls.NewLimitListener(ktls.NewListener(rawListener, tlsConfig), config.DefaultServerGoroutineLimit)
		s.listenerMu.Lock()
		s.httpsListeners = append(s.httpsListeners, httpsListener)
		s.listenerMu.Unlock()

		// TLSConfig stays nil on the http.Server (the ktls listener already
		// wraps eTLS), which lets Serve() auto-configure HTTP/2; ALPN "h2"
		// conns are then dispatched to the bundled h2 server.
		dohSrv := &http.Server{
			Handler: s.dohHandler, // wrapped: carries the injected ODoH DoH-family middleware
			// ReadTimeout bounds the POST body too: MaxBytesReader caps its
			// SIZE, IdleTimeout does not apply mid-request — a client
			// dripping 1 byte/s would otherwise hold the connection slot
			// (and its LimitListener cap) for hours.
			ReadTimeout:       config.DefaultHTTPReadTimeout,
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
			// Header+request-line cap: admits the widest legal GET (RFC
			// 8484 §4.1 base64url of a 64 KiB dns parameter reaches ~88 KB)
			// while stopping megabyte-URI parse floods before net/url runs.
			MaxHeaderBytes: config.DefaultHTTPMaxHeaderBytes,
		}
		s.listenerMu.Lock()
		s.dohServers = append(s.dohServers, dohSrv)
		s.listenerMu.Unlock()

		capturedSrv := dohSrv
		capturedListener := httpsListener
		s.groups.doh.Go(func() error {
			defer zdnsutil.HandlePanic("DoH server")
			if err := capturedSrv.Serve(capturedListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				if s.ctx.Err() != nil {
					return nil
				}
				log.Warnf("TLS: DoH serve failed: %v", err)
			}
			return nil
		})
	}
	log.Infof("TLS: DoH server started on %v", addrs)
	return nil
}

// ServeHTTP handles incoming DoH and DoH3 HTTP requests, parsing the DNS query
// from GET or POST and returning the DNS response.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.handler == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	expectedPath := zdnsutil.NormalizeHTTPPath(s.cfg.HTTPSEndpoint, config.DefaultQueryPath)
	expectedPath3 := zdnsutil.NormalizeHTTPPath(s.cfg.HTTP3Endpoint, config.DefaultQueryPath)

	// Credential precedence, strongest first: the verified mTLS client
	// certificate (RFC 8446 §4.4.2 — the chain validated against
	// ClientCAs) overwrites the path and SNI forms, which are
	// client-chosen strings.  The path match still runs first: pathOK
	// drives the 404, the certificate only claims the name.
	clientName, pathOK := zdnsutil.ClientNameFromPath(r.URL.Path, expectedPath)
	if !pathOK {
		if name3, ok3 := zdnsutil.ClientNameFromPath(r.URL.Path, expectedPath3); ok3 {
			clientName, pathOK = name3, true
		}
	}
	if !pathOK {
		http.NotFound(w, r)
		return
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		leaf := r.TLS.PeerCertificates[0]
		if name := zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, s.cfg.Domain); name != "" {
			clientName = name
		}
	}
	// SNI fallback: "https://{name}.{domain}{endpoint}" names the client
	// without a path segment (only when the path form didn't carry one).
	if clientName == "" && r.TLS != nil {
		clientName = zdnsutil.ClientNameFromSNI(r.TLS.ServerName, s.cfg.Domain)
	}

	req, statusCode := s.parseDOHRequest(r, w)
	if req == nil {
		http.Error(w, http.StatusText(statusCode), statusCode)
		return
	}

	clientIP := zdnsutil.ClientIPFromRequest(r.RemoteAddr, s.trustedProxies, r.Header)

	protocol := config.ProtoHTTPS
	if strings.HasPrefix(r.Proto, "HTTP/3") {
		protocol = config.ProtoHTTP3
		// Retry whitelisting for HTTP/3 peers happens in
		// handleHTTP3Connections at accept time, on the shard's own cache.
	}
	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, ClientName: clientName, IsSecure: true, Protocol: protocol})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}
	if response != nil {
		defer pool.DefaultMessage.Put(response)
	}

	if err := s.respondDOH(w, response, r.Method); err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: DoH response failed for %s: %v", r.URL.String(), err)
		}
	}
}

func (s *Server) parseDOHRequest(r *http.Request, w http.ResponseWriter) (msg *dns.Msg, statusCode int) {
	// Validate GET request size before delegating to the library parser.
	// The limit bounds the raw DNS wire message (RFC 8484 §4.1/§4.2.1) —
	// base64 expands ~4/3, so gate on the encoded upper bound FIRST: any
	// valid base64 parameter longer than EncodedLen(limit) decodes above
	// the limit, and rejecting it needs no decode allocation.  Only the
	// ≤4-character boundary band below that bound has quantum slack large
	// enough to decode above the limit — decode just that band to keep the
	// exact-wire-size semantics (valid messages between ~49KB and 64KB
	// pass, matching the POST path); shorter parameters decode strictly
	// below the limit and are parsed (and re-decoded) by dnshttp.Request.
	if r.Method == http.MethodGet {
		dnsParam, _ := zdnsutil.RawQueryParam(r.URL.RawQuery, "dns")
		if dnsParam == "" {
			return nil, http.StatusBadRequest
		}
		maxEncoded := base64.RawURLEncoding.EncodedLen(config.DefaultDOHMaxRequestSize)
		switch {
		case len(dnsParam) > maxEncoded:
			return nil, http.StatusBadRequest
		case len(dnsParam) > maxEncoded-4:
			if decoded, err := base64.RawURLEncoding.DecodeString(dnsParam); err != nil || len(decoded) > config.DefaultDOHMaxRequestSize {
				return nil, http.StatusBadRequest
			}
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize)
	}

	req, err := dnshttp.Request(r)
	if err != nil {
		// RFC 8484 §4.2.1: POST with wrong Content-Type → 415.
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "" &&
			!strings.HasPrefix(r.Header.Get("Content-Type"), dnshttp.MimeType) {
			return nil, http.StatusUnsupportedMediaType
		}
		return nil, http.StatusBadRequest
	}

	return req, http.StatusOK
}

func (s *Server) respondDOH(w http.ResponseWriter, response *dns.Msg, method string) error {
	if response == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return nil
	}

	// Pre-packed cache-hit wires are served verbatim — Pack would
	// re-serialize the nil RR sections into a header-only wire.
	if len(response.Data) == 0 {
		if err := response.Pack(); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return fmt.Errorf("pack response: %w", err)
		}
	}
	// RFC 8484 body = bare DNS message — strip Msg.Data's length prefix.
	bytes := response.Data[dns.MsgPrefixSize:]

	w.Header().Set("Content-Type", dnshttp.MimeType)
	// RFC 8484 §5.1: on GET, Cache-Control max-age SHOULD equal the
	// smallest TTL in the Answer section (SOA MINIMUM for negative
	// responses) — shared with the TLCP DoH handler via
	// dnsutil.DOHCacheControl.  POST responses are not cacheable ("not
	// advised for DoH", §5.1), so they never advertise a freshness
	// lifetime.
	if method == http.MethodGet {
		w.Header().Set("Cache-Control", zdnsutil.DOHCacheControl(response))
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	n, err := w.Write(bytes) //nolint:gosec // G705: DNS wire format, not user-facing HTML
	if n != len(bytes) {
		// Write may legally return n < len with err == nil — the %w would
		// render %!w(<nil>).
		if err != nil {
			return fmt.Errorf("short write: %d/%d bytes: %w", n, len(bytes), err)
		}
		return fmt.Errorf("short write: %d/%d bytes", n, len(bytes))
	}
	return err
}

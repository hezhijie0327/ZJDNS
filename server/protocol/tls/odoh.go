// Oblivious DoH (RFC 9230) listener: a dedicated-port HTTPS server serving
// the target query endpoint (decrypt→resolve→encrypt), the relay forwarding
// endpoint (/proxy — ciphertext-in/ciphertext-out), and the well-known key
// config endpoint (/.well-known/odohconfigs).

package tls

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ktls"
	"zjdns/internal/log"
	"zjdns/internal/odoh"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// startODoHServer starts the dedicated-port oDoH server.  It shares the DoH
// listener stack (eTLS + ktls + net/http h2) and its lifecycle bookkeeping:
// listeners and http.Servers append to the same slices, so Shutdown and
// closeListeners cover oDoH without extra wiring.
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
			Handler:           http.HandlerFunc(s.serveODoH),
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
				log.Warnf("TLS: oDoH Serve error: %v", err)
			}
			return nil
		})
	}
	log.Infof("TLS: oDoH server started on %v (mode %s, target %s)", addrs, s.odohMode, s.odohQueryPath)
	return nil
}

// serveODoH routes oDoH HTTP requests by path: the target query endpoint,
// the relay endpoint, and the key-config discovery endpoint.
func (s *Server) serveODoH(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case s.odohQueryPath:
		if s.odohKeys == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHQuery(w, r)
	case config.DefaultODoHRelayPath:
		if s.odohRelayClient == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHRelay(w, r)
	case config.DefaultODoHConfigPath:
		if s.odohConfigs == nil {
			http.NotFound(w, r)
			return
		}
		s.serveODoHConfigs(w, r)
	default:
		http.NotFound(w, r)
	}
}

// serveODoHConfigs publishes the ObliviousDoHConfigs blob clients fetch for
// key discovery (RFC 9230 §5 — the discovery mechanism itself is out of
// scope there; routedns clients GET this exact path).
func (s *Server) serveODoHConfigs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/ohttp-keys")
	w.Header().Set("Cache-Control", "max-age=3600")
	//nolint:gosec // G705: HPKE key-config wire format, not user-facing HTML
	_, _ = w.Write(s.odohConfigs)
}

// serveODoHQuery handles an oDoH target exchange: validate the HTTP envelope
// (RFC 9230 §4.1), decrypt the query, resolve it through the middleware
// chain, and encrypt the answer under the query's HPKE context (§8).  DNS
// failures (SERVFAIL etc.) stay inside the encrypted 2xx body, mirroring DoH.
func (s *Server) serveODoHQuery(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.handler == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "only POST is allowed", http.StatusMethodNotAllowed)
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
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
	plain, rctx, err := odoh.OpenQuery(msg, s.odohKeys)
	if errors.Is(err, odoh.ErrUnknownKeyID) {
		// RFC 9230 §8 step 1: unknown key_id is an authorization failure.
		http.Error(w, "unknown key id", http.StatusUnauthorized)
		return
	}
	if err != nil {
		log.Debugf("TLS: oDoH decrypt failed from %s: %v", r.RemoteAddr, err)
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
	response := s.handler.ServeDNS(req, edns.RequestMeta{ClientIP: clientIP, IsSecure: true, Protocol: config.ProtoODOH})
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
		log.Debugf("TLS: oDoH seal response failed for %s: %v", r.URL.String(), err)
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

// serveODoHRelay forwards an oblivious query to its target without ever
// seeing the plaintext (RFC 9230 §4.1 proxy behavior).  Routing comes from
// the targethost/targetpath query parameters — the exact form routedns's
// client emits for the https://host/proxy{?targethost,targetpath} template.
func (s *Server) serveODoHRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "only POST is allowed", http.StatusMethodNotAllowed)
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
		http.Error(w, "only contentType oblivious-dns-message allowed", http.StatusUnsupportedMediaType)
		return
	}
	targetHost := r.URL.Query().Get("targethost")
	targetPath := r.URL.Query().Get("targetpath")
	if !odohValidTargetHost(targetHost) {
		http.Error(w, "invalid targethost", http.StatusBadRequest)
		return
	}
	if !odohValidTargetPath(targetPath) {
		http.Error(w, "invalid targetpath", http.StatusBadRequest)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		http.Error(w, "query body too large", http.StatusRequestEntityTooLarge)
		return
	}

	target := "https://" + targetHost + targetPath
	//nolint:gosec // G704: forwarding to the client-supplied targethost/targetpath IS the oDoH relay contract (RFC 9230 §4.1); both are validated above and the payload is HPKE ciphertext the relay cannot read.
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "invalid target request", http.StatusBadRequest)
		return
	}
	req.Header.Set("Content-Type", config.MimeTypeODOH)
	req.Header.Set("Accept", config.MimeTypeODOH)
	// RFC 9230 §4.5: proxies MUST NOT forward client-identifying headers.
	req.Header.Del("Forwarded")
	req.Header.Del("X-Forwarded-For")
	req.Header.Del("X-Real-IP")

	//nolint:gosec // G704: see the request-construction note above.
	resp, err := s.odohRelayClient.Do(req)
	if err != nil {
		// RFC 9230 §4.1: target connection failures are 502 with a
		// Proxy-Status error parameter.
		w.Header().Set("Proxy-Status", `error="connection_failed"`)
		http.Error(w, "failed to reach target", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// Forward the target's failure status untouched (§4.3) with the
		// received-status marker so clients can attribute it.
		w.Header().Set("Proxy-Status", fmt.Sprintf("received-status=%d", resp.StatusCode))
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, config.DefaultDOHMaxRequestSize))
		return
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, config.MimeTypeODOH) {
		// RFC 9230 §4.3: successful proxied responses MUST carry the oDoH
		// content type — a target that omits it is broken, not the client.
		w.Header().Set("Proxy-Status", `error="http_response_error"`)
		http.Error(w, "target response missing oblivious content type", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", config.MimeTypeODOH)
	w.Header().Set("Proxy-Status", fmt.Sprintf("received-status=%d", resp.StatusCode))
	_, _ = io.Copy(w, io.LimitReader(resp.Body, config.DefaultDOHMaxRequestSize))
}

// odohValidTargetHost accepts IP literals, DNS hostname shapes, and an
// optional ":port" suffix (routedns's relay regex rejects IP targets and
// carries no port — useless for loopback testing — so ZJDNS's relay is
// deliberately more permissive).
func odohValidTargetHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		port, perr := strconv.Atoi(p)
		if perr != nil || port < 1 || port > 65535 || h == "" {
			return false
		}
		if net.ParseIP(h) != nil {
			return true
		}
		host = h
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			switch {
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

// odohValidTargetPath validates the relay's target path parameter: rooted,
// bounded, and without traversal segments (mirrors routedns's proxy checks).
func odohValidTargetPath(path string) bool {
	if path == "" || len(path) > 1024 || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

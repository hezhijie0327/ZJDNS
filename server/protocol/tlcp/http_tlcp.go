package tlcp

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns/dnshttp"
	"gitee.com/Trisia/gotlcp/tlcp"

	"codeberg.org/miekg/dns"
	"github.com/emmansun/gmsm/smx509"
)

// connCtxKey is the request-context key under which StashConn parks the
// per-connection *tlcp.Conn.  net/http keeps no net.Conn in the request
// context itself (ServerContextKey holds the *http.Server), and r.TLS is
// populated only for *crypto/tls.Conn — the TLCP conn must be carried
// explicitly for the SNI credential read.
type connCtxKey struct{}

// StashConn is the http.Server.ConnContext hook that parks the underlying
// connection in each request's context; the handshake has completed by the
// time the request is served, so ConnectionState() reports the client's
// ServerName there.
func StashConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connCtxKey{}, c)
}

// ServerName returns the SNI the client presented on the request's TLCP
// connection ("" when the request did not arrive over a TLCP conn): the
// "{name}.{domain}" client-name credential source for the services riding
// this listener, which cannot read the stashed conn themselves.
func ServerName(r *http.Request) string {
	conn, ok := r.Context().Value(connCtxKey{}).(net.Conn)
	if !ok {
		return ""
	}
	tc, ok := conn.(*tlcp.Conn)
	if !ok {
		return ""
	}
	return tc.ConnectionState().ServerName
}

// PeerCertificates returns the client certificate chain the request's TLCP
// connection presented (empty without inbound mTLS or a non-TLCP conn):
// the strongest client-name credential source for the services riding this
// listener — PeerCertificates[0] is the §6.4.5.7 sign certificate, verified
// against ClientCAs by the handshake.
func PeerCertificates(r *http.Request) []*smx509.Certificate {
	conn, ok := r.Context().Value(connCtxKey{}).(net.Conn)
	if !ok {
		return nil
	}
	tc, ok := conn.(*tlcp.Conn)
	if !ok {
		return nil
	}
	return tc.ConnectionState().PeerCertificates
}

// CertIdentity converts the request's verified client certificate into the
// (SAN DNS names, CN) pair the JSON API's client-name credential consumes —
// the TLCP family's override for r.TLS, which stays nil on TLCP
// connections.
func CertIdentity(r *http.Request) (dnsNames []string, commonName string) {
	certs := PeerCertificates(r)
	if len(certs) == 0 {
		return nil, ""
	}
	return certs[0].DNSNames, certs[0].Subject.CommonName
}

func (s *Server) startDOHServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("tcp", s.dohPort)
	if err != nil {
		return fmt.Errorf("resolve bind addrs: %w", err)
	}

	for _, addr := range addrs {
		rawListener, err := net.Listen("tcp", addr)
		if err != nil {
			// Fail fast, matching tls/https.go and the server's own
			// startup policy.
			return fmt.Errorf("TLCP DoH listen on %s: %w", addr, err)
		}
		keepAliveListener := &zdnsutil.TCPKeepAliveListener{Listener: rawListener, KeepAlivePeriod: config.DefaultTCPKeepAlivePeriod}

		tlcpCfg := s.tlcpConfig.Clone()
		tlcpCfg.NextProtos = config.NextProtoHTTPTLCP
		tlcpListener := tlcp.NewListener(keepAliveListener, tlcpCfg)

		dohSrv := &http.Server{
			Handler:     s.dohHandler(),
			ConnContext: StashConn,
			// ReadTimeout bounds the POST body (IdleTimeout does not apply
			// mid-request); MaxHeaderBytes admits the widest legal RFC 8484
			// §4.1 GET while capping header floods.
			ReadTimeout:       config.DefaultHTTPReadTimeout,
			ReadHeaderTimeout: config.DefaultHTTPReadHeaderTimeout,
			WriteTimeout:      config.DefaultHTTPServerWriteTimeout,
			IdleTimeout:       config.DefaultHTTPServerIdleTimeout,
			MaxHeaderBytes:    config.DefaultHTTPMaxHeaderBytes,
			TLSNextProto:      make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		}
		s.listenerMu.Lock()
		s.dohListeners = append(s.dohListeners, tlcpListener)
		s.dohServers = append(s.dohServers, dohSrv)
		s.listenerMu.Unlock()

		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("TLCP DoH server")
			if err := dohSrv.Serve(tlcpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warnf("TLCP: DoH serve failed: %v", err)
			}
			return nil
		})
	}
	log.Infof("TLCP: DoH server started on %v (TLCP HTTP/1.1)", addrs)
	return nil
}

// ServeDOH handles HTTPoverTLCP requests (exported for shared-port Manager).
func (s *Server) ServeDOH(w http.ResponseWriter, r *http.Request) {
	s.dohHandler().ServeHTTP(w, r)
}

func (s *Server) serveDOH(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.handler == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	endpoint := zdnsutil.NormalizeHTTPPath(s.dohEndpoint, config.DefaultQueryPath)

	// Credential precedence, strongest first: the verified mTLS client
	// certificate (§6.4.5.7 sign cert), the "{endpoint}/{name}" path form
	// (NextDNS-style), then the "{name}.{domain}" SNI form.  The path match
	// still runs first: pathOK drives the 404, the certificate only claims
	// the name.  r.TLS stays nil — net/http only populates it for
	// *crypto/tls.Conn — so ServerName and PeerCertificates read the TLCP
	// conn stashed by the ConnContext hook; the handshake has completed by
	// the time the request is served.
	clientName, pathOK := zdnsutil.ClientNameFromPath(r.URL.Path, endpoint)
	if !pathOK {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if certs := PeerCertificates(r); len(certs) > 0 {
		if name := zdnsutil.ClientNameFromCert(certs[0].DNSNames, certs[0].Subject.CommonName, s.domain); name != "" {
			clientName = name
		}
	}
	if clientName == "" {
		clientName = zdnsutil.ClientNameFromSNI(ServerName(r), s.domain)
	}

	// Validate GET request size before delegation — gate on the base64url
	// encoded upper bound FIRST (no decode allocation); only the ≤4-char
	// boundary band below EncodedLen(limit) has quantum slack large enough
	// to decode above the limit, so decode just that band to keep the
	// exact-wire-size semantics (mirrors tls/https.go; invalid base64 in
	// shorter parameters still 400s via the dnshttp.Request error path).
	if r.Method == http.MethodGet {
		dnsParam, _ := zdnsutil.RawQueryParam(r.URL.RawQuery, "dns")
		maxEncoded := base64.RawURLEncoding.EncodedLen(config.DefaultDOHMaxRequestSize)
		if len(dnsParam) > maxEncoded {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}
		if len(dnsParam) > maxEncoded-4 {
			if decoded, err := base64.RawURLEncoding.DecodeString(dnsParam); err != nil || len(decoded) > config.DefaultDOHMaxRequestSize {
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize)
	}

	msg, err := dnshttp.Request(r)
	if err != nil {
		// RFC 8484 §4.2.1: POST with a non-dns-message Content-Type → 415
		// (mirrors the TLS DoH handler, tls/https.go).
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "" &&
			!strings.HasPrefix(r.Header.Get("Content-Type"), dnshttp.MimeType) {
			http.Error(w, http.StatusText(http.StatusUnsupportedMediaType), http.StatusUnsupportedMediaType)
			return
		}
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	clientIP := zdnsutil.ClientIPFromRequest(r.RemoteAddr, s.trustedProxies, r.Header)

	resp := s.handler.ServeDNS(msg, &edns.RequestMeta{ClientIP: clientIP, ClientName: clientName, IsSecure: true, Protocol: config.ProtoHTTPTLCP})
	if resp == msg { //nolint:revive // identity guard: ServeDNS must never return the request
		resp = nil
	}
	if resp == nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	defer pool.DefaultMessage.Put(resp)

	// Pre-packed cache-hit wires are served verbatim — Pack would
	// re-serialize the nil RR sections into a header-only wire.
	if len(resp.Data) == 0 {
		if err := resp.Pack(); err != nil {
			if log.IsDebug() {
				log.Debugf("TLCP: DoH pack failed: %v", err)
			}
			http.Error(w, "pack error", http.StatusInternalServerError)
			return
		}
	}

	w.Header().Set("Content-Type", dnshttp.MimeType)
	// RFC 8484 §5.1 (SHOULD): on GET, the smallest answer TTL (SOA MINIMUM
	// for negative responses) — shared with the TLS DoH handler via
	// dnsutil.DOHCacheControl.  POST responses are not cacheable ("not
	// advised for DoH", §5.1), so they never advertise a freshness lifetime.
	if r.Method == http.MethodGet {
		w.Header().Set("Cache-Control", zdnsutil.DOHCacheControl(resp))
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	// Write error is intentionally ignored — partial response cannot be
	// recovered. Client will detect truncation via connection close.
	// RFC 8484 body = bare DNS message — strip Msg.Data's length prefix.
	_, _ = w.Write(resp.Data[dns.MsgPrefixSize:]) //nolint:gosec // G705: DNS wire format bytes, not HTML
}

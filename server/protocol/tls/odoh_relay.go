// Oblivious DoH relay (RFC 9230 §4.1, §4.3): forwards sealed queries to their
// target without ever seeing the plaintext.  Routing arrives entirely in the
// URL query: targethost / targetpath name the target this relay forwards to.

package tls

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/odoh"
	"zjdns/internal/resolv"
)

// odohTarget is the validated routing of one relay request: a URL host
// (host[:port]) and an absolute path.
type odohTarget struct {
	host string
	path string
}

// odohTargetKey carries the client-named target hostname through the
// forwarding request's context into the transport's dialer, which uses it as
// the TLS ServerName — certificate verification stays bound to the name the
// client chose even though the connection dials the relay-validated address.
type odohTargetKey struct{}

const (
	// odohMaxHopHostLen bounds a routing host parameter.
	odohMaxHopHostLen = 253
	// odohMaxTargetPathLen bounds a routing path parameter.
	odohMaxTargetPathLen = 1024

	// Relayed requests and forwarded responses carry no cache value
	// (RFC 9230 §4.1).
	odohRelayCacheControl = "no-cache, no-store"

	// Proxy-Status error parameters for relay rejections (RFC 9230 §4.1
	// names the types; RFC 9209 defines the field).
	odohProxyStatusRequestError  = `error="http_request_error"`
	odohProxyStatusRequestDenied = `error="http_request_denied"; details="target address denied by the relay policy"`
	odohProxyStatusResponseError = `error="http_response_error"`
	odohProxyStatusConnFailed    = `error="connection_failed"`
)

var (
	// odohCGNAT is the shared-address range (RFC 6598) relay traffic must
	// never reach by default: not IsPrivate by Go's definition, yet it
	// hosts internal services (cloud metadata endpoints among them).
	odohCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	// odohRelayDialer is the relay transport's underlying dialer.
	odohRelayDialer = &net.Dialer{KeepAlive: config.DefaultTCPKeepAlivePeriod}

	errODoHHopEmpty     = errors.New("empty hop")
	errODoHHopInvalid   = errors.New("invalid routing parameter")
	errODoHHopLoop      = errors.New("routing loop")
	errODoHTargetDenied = errors.New("target denied by relay policy")
)

// odohTargetPortNum extracts the target port of a parsed routing host
// (odohParseHopHost guarantees the shape): default 443 when the host carries
// no port.
func odohTargetPortNum(host string) int {
	if _, p, err := net.SplitHostPort(host); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	return config.DefaultODoHRelayAllowPorts[0]
}

// odohRelayPortAllowed reports whether port is on family f's target-port
// allowlist.
func (s *Server) odohRelayPortAllowed(f *odohFamily, port int) bool {
	_, ok := f.relayPorts[port]
	return ok
}

// portString returns the host's port, defaulting to 443 — the relay always
// forwards over TLS (RFC 9230 §4.1).
func (t odohTarget) portString() string {
	if _, port, err := net.SplitHostPort(t.host); err == nil {
		return port
	}
	return config.DefaultHTTPSPort
}

func odohTargetContext(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, odohTargetKey{}, host)
}

// serveODoHRelay forwards a sealed query to the target without ever seeing

func (s *Server) serveODoHRelay(w http.ResponseWriter, r *http.Request, f *odohFamily) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.rejectODoHRelay(w, http.StatusMethodNotAllowed, odohProxyStatusRequestError, "only POST is allowed")
		return
	}
	if !odoh.IsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
		s.rejectODoHRelay(w, http.StatusUnsupportedMediaType, odohProxyStatusRequestError, "only contentType oblivious-dns-message allowed")
		return
	}
	target, err := parseODoHTarget(r.URL.Query(), r.Host)
	if err != nil {
		status, msg := http.StatusBadRequest, "invalid targethost or targetpath"
		if errors.Is(err, errODoHHopLoop) {
			// 508 Loop Detected — the request names this relay as its own
			// target, which an oDoH chain must never do.
			status, msg = http.StatusLoopDetected, "routing loop detected"
		}
		s.rejectODoHRelay(w, status, odohProxyStatusRequestError, msg)
		return
	}
	// Target-port policy: the relay dials TLS to whatever port the client
	// names, so an unrestricted list doubles as a public-internet port
	// prober — the same gap the DNSCrypt anonymized relay closes with
	// allowed_ports.  Fail-closed: DefaultODoHRelayAllowPorts (443) unless
	// the operator configures relay_allow_ports.
	if !s.odohRelayPortAllowed(f, odohTargetPortNum(target.host)) {
		s.rejectODoHRelay(w, http.StatusForbidden, odohProxyStatusRequestDenied, "target port denied by relay policy")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		s.rejectODoHRelay(w, http.StatusRequestEntityTooLarge, odohProxyStatusRequestError, "query body too large")
		return
	}
	if len(body) == 0 {
		s.rejectODoHRelay(w, http.StatusBadRequest, odohProxyStatusRequestError, "empty request body")
		return
	}

	// The forwarded URL is pinned to an address THIS relay resolved and
	// validated — never the raw client string.  The client-named hostname
	// rides the request context into the transport's dialer, which keeps it
	// as the TLS ServerName (certificate verification and SNI stay bound to
	// the name the client chose while the connection itself can only reach
	// the address the destination policy approved).
	dialIP, err := s.odohResolveTarget(r.Context(), target.host, f.relayAllowPrivate)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH relay target %s denied: %v", target.host, err)
		}
		if errors.Is(err, errODoHTargetDenied) {
			s.rejectODoHRelay(w, http.StatusForbidden, odohProxyStatusRequestDenied, "target denied by relay policy")
		} else {
			s.rejectODoHRelay(w, http.StatusBadGateway, odohProxyStatusConnFailed, "failed to resolve target")
		}
		return
	}
	next := &url.URL{Scheme: "https", Host: net.JoinHostPort(dialIP.String(), target.portString()), Path: target.path}
	//nolint:gosec // G704: forwarding to the client-named target IS the oDoH relay contract (RFC 9230 §4.1); the URL host is the relay-validated address, the hostname rides the dial context for certificate verification, and the payload is HPKE ciphertext this relay cannot read.
	// ServerName must be the bare hostname — a port-suffixed name breaks
	// the handshake.
	targetName, _, nameErr := net.SplitHostPort(target.host)
	if nameErr != nil {
		targetName = strings.Trim(target.host, "[]")
	}
	req, err := http.NewRequestWithContext(odohTargetContext(r.Context(), targetName), http.MethodPost, next.String(), bytes.NewReader(body))
	if err != nil {
		s.rejectODoHRelay(w, http.StatusBadRequest, odohProxyStatusRequestError, "invalid targethost or targetpath")
		return
	}
	req.Header.Set("Content-Type", config.MimeTypeODOH)
	req.Header.Set("Accept", config.MimeTypeODOH)
	req.Header.Set("Cache-Control", odohRelayCacheControl)
	req.Header.Set("User-Agent", config.DefaultProjectName+"/"+config.DefaultVersion)

	//nolint:gosec // G704: see the request-construction note above.
	resp, err := f.relayClient.Do(req)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH relay forward to %s failed: %v", next.Host, err)
		}
		if errors.Is(err, errODoHTargetDenied) {
			s.rejectODoHRelay(w, http.StatusForbidden, odohProxyStatusRequestDenied, "target denied by relay policy")
			return
		}
		s.rejectODoHRelay(w, http.StatusBadGateway, odohProxyStatusConnFailed, "failed to reach target")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// RFC 9230 §4.3: the target's status reaches the client unmodified — a
	// 401 from a rotated target key must trigger a config refetch — and
	// successful responses carry the oDoH media type.
	proxyStatus := "received-status=" + strconv.Itoa(resp.StatusCode)
	if !odoh.IsMediaType(resp.Header.Get("Content-Type"), config.MimeTypeODOH) {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			s.rejectODoHRelay(w, http.StatusBadGateway, odohProxyStatusResponseError, "target response missing oblivious content type")
			return
		}
		// An error body is the target's own error page, not relay payload:
		// forward the status and nothing else.
		w.Header().Set("Proxy-Status", proxyStatus)
		w.WriteHeader(resp.StatusCode)
		return
	}
	h := w.Header()
	h.Set("Content-Type", config.MimeTypeODOH)
	h.Set("Cache-Control", odohRelayCacheControl)
	h.Set("Proxy-Status", proxyStatus)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, config.DefaultDOHMaxRequestSize+512))
}

// rejectODoHRelay answers a relay rejection with its Proxy-Status error
// parameter (RFC 9230 §4.1 requires one on every 4xx).
func (s *Server) rejectODoHRelay(w http.ResponseWriter, status int, proxyStatus, msg string) {
	w.Header().Set("Proxy-Status", proxyStatus)
	http.Error(w, msg, status)
}

// newODoHRelayClient builds family f's relay forwarding client.  Target
// certificates are verified against system roots unless the operator opted
// out for private or self-signed targets; the URL host is the
// relay-validated address (odohResolveTarget), and DialTLSContext restores
// the client-named hostname as the TLS ServerName so verification and SNI
// stay bound to that name.  Redirects are never followed — a relay that
// followed one would re-send the query to a host the client never named.
func (s *Server) newODoHRelayClient(f *odohFamily) *http.Client {
	tlsConfig := &stdtls.Config{}
	if f.relaySkipTLSVerify {
		//nolint:gosec // G402: explicit operator opt-in for targets serving private or self-signed certificates; client privacy does not depend on this hop (HPKE ciphertext only)
		tlsConfig.InsecureSkipVerify = true
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		MaxIdleConns:        config.DefaultMaxIdleConns,
		MaxIdleConnsPerHost: config.DefaultMaxIdleConnsPerHost,
		IdleConnTimeout:     config.DefaultHTTPIdleConnTimeout,
		TLSClientConfig:     tlsConfig,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return s.dialODoHRelay(f, ctx, network, addr)
		},
		ReadBufferSize:         32 << 10,
		MaxResponseHeaderBytes: 1 << 16,
	}
	// The handshake clones the transport's TLS config (trust roots, verify
	// mode, InsecureSkipVerify) and adds the client-named hostname from the
	// request context as ServerName — the URL host is the relay-validated
	// address and can never carry that name.
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, _ := ctx.Value(odohTargetKey{}).(string)
		cfg := tr.TLSClientConfig.Clone()
		if name != "" {
			cfg.ServerName = name
		}
		conn, err := s.dialODoHRelay(f, ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tlsConn := stdtls.Client(conn, cfg)
		handshakeCtx, cancel := context.WithTimeout(ctx, config.DefaultTLSHandshakeTimeout)
		defer cancel()
		if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake with target %s: %w", name, err)
		}
		return tlsConn, nil
	}
	return &http.Client{
		Timeout:   config.DefaultDNSQueryTimeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// dialODoHRelay is family f's relay transport dialer.  Unless private
// targets are allowed, it enforces the destination policy after name
// resolution — a public hostname resolving to a private address must not
// reach internal services (the DNSCrypt anonymized-relay gate, applied at
// dial time).
func (s *Server) dialODoHRelay(f *odohFamily, ctx context.Context, network, addr string) (net.Conn, error) {
	if !f.relayAllowPrivate {
		if err := odohDenyNonPublic(ctx, addr); err != nil {
			return nil, err
		}
	}
	return resolv.Default.DialContext(ctx, network, addr, odohRelayDialer)
}

// odohDenyNonPublic rejects addr when it is, or resolves to, anything but a
// public unicast address outside the shared-address range.
func odohDenyNonPublic(ctx context.Context, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return odohCheckHopAddr(ip)
	}
	ips, err := resolv.Default.LookupHost(ctx, host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: %s resolves to no address", errODoHTargetDenied, host)
	}
	for _, ip := range ips {
		a, _ := netip.AddrFromSlice(ip) // an unparsable slice yields the invalid Addr, which is denied
		if err := odohCheckHopAddr(a); err != nil {
			return err
		}
	}
	return nil
}

// odohCheckHopAddr reports errODoHTargetDenied unless ip is a public unicast
// address: never loopback, private (RFC 1918 / IPv6 ULA), link-local,
// unspecified, multicast, or shared-address (RFC 6598).
func odohCheckHopAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !odohCGNAT.Contains(ip) {
		return nil
	}
	return fmt.Errorf("%w: %s", errODoHTargetDenied, ip)
}

// odohResolveTarget resolves the target host and applies the destination
// policy to every resolved address (public unicast only, unless the relay
// opted in to private targets).  Returns the address the forward may dial.
func (s *Server) odohResolveTarget(ctx context.Context, host string, allowPrivate bool) (netip.Addr, error) {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	if name == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty target host", errODoHTargetDenied)
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		if !allowPrivate {
			if checkErr := odohCheckHopAddr(ip); checkErr != nil {
				return netip.Addr{}, checkErr
			}
		}
		return ip, nil
	}
	ips, err := resolv.Default.LookupHost(ctx, name)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolving target %s: %w", name, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s resolves to no address", errODoHTargetDenied, name)
	}
	for _, ip := range ips {
		a, _ := netip.AddrFromSlice(ip)
		if allowPrivate {
			// Private targets are the explicit opt-in — every resolved
			// address is acceptable, loopback included.
			return a, nil
		}
		if checkErr := odohCheckHopAddr(a); checkErr == nil {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w: %s resolves to no permitted address", errODoHTargetDenied, name)
}

// parseODoHTarget validates the routing query of a relay request: exactly
// the targethost and targetpath parameters, nothing else.  self is the
// authority the client used to reach this relay — a request naming it again
// is a loop.
func parseODoHTarget(q url.Values, self string) (odohTarget, error) {
	if len(q) != 2 {
		return odohTarget{}, errODoHHopInvalid
	}
	host, err := odohParseHopHost(q.Get("targethost"))
	path := q.Get("targetpath")
	if err != nil || !odohValidTargetPath(path) {
		return odohTarget{}, errODoHHopInvalid
	}
	if self != "" && odohAuthority(host) == odohAuthority(self) {
		return odohTarget{}, errODoHHopLoop
	}
	return odohTarget{host: host, path: path}, nil
}

// odohAuthority normalizes a routing host to its URL authority: lower-cased
// host plus effective port.
func odohAuthority(host string) string {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		h, p = strings.Trim(host, "[]"), config.DefaultODoHPort
	}
	return net.JoinHostPort(strings.ToLower(h), p)
}

// odohParseHopHost validates a routing host — DNS name, IP literal, or
// either with a port — and returns it in canonical URL form: IPv6 literals
// are always bracketed, and an IPv6 literal without a port gains the default
// one.  Only these shapes pass, so no userinfo or delimiter can smuggle a
// different URL past the routing checks.  An empty host reports
// errODoHHopEmpty.
func odohParseHopHost(host string) (string, error) {
	if host == "" {
		return "", errODoHHopEmpty
	}
	if len(host) > odohMaxHopHostLen {
		return "", errODoHHopInvalid
	}
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 || h == "" {
			return "", errODoHHopInvalid
		}
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		switch {
		case port != "":
			return net.JoinHostPort(name, port), nil
		case ip.Is6():
			return net.JoinHostPort(ip.String(), config.DefaultODoHPort), nil
		default:
			return host, nil
		}
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return "", errODoHHopInvalid
		}
		for _, c := range label {
			switch {
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
			default:
				return "", errODoHHopInvalid
			}
		}
	}
	return host, nil
}

// odohValidTargetPath validates a routing path parameter: rooted, bounded,
// and without traversal segments.
func odohValidTargetPath(path string) bool {
	if path == "" || len(path) > odohMaxTargetPathLen || !strings.HasPrefix(path, "/") {
		return false
	}
	return !slices.Contains(strings.Split(path, "/"), "..")
}

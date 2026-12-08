// The oDoH relay role (RFC 9230 §4.1, §4.3): forwards sealed queries to
// their target without ever seeing the plaintext.  Routing arrives entirely
// in the URL query: targethost / targetpath name the target this relay
// forwards to.

package odoh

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

// relayTarget is the validated routing of one relay request, parsed once
// from the query parameters: the canonical URL host (host[:port]), the bare
// hostname, the effective TLS port (default 443 — the relay always
// forwards over TLS, RFC 9230 §4.1), and the absolute path.
type relayTarget struct {
	host string
	name string
	port int
	path string
}

// relayTargetKey carries the client-named target hostname through the
// forwarding request's context into the transport's dialer, which uses it as
// the TLS ServerName — certificate verification stays bound to the name the
// client chose even though the connection dials the relay-validated address.
type relayTargetKey struct{}

const (
	// maxHopHostLen bounds a routing host parameter.
	maxHopHostLen = 253
	// maxTargetPathLen bounds a routing path parameter.
	maxTargetPathLen = 1024

	// Relayed requests and forwarded responses carry no cache value
	// (RFC 9230 §4.1).
	relayCacheControl = "no-cache, no-store"

	// Proxy-Status error parameters for relay rejections (RFC 9230 §4.1
	// names the types; RFC 9209 defines the field).
	proxyStatusRequestError  = `error="http_request_error"`
	proxyStatusRequestDenied = `error="http_request_denied"; details="target address denied by the relay policy"`
	proxyStatusResponseError = `error="http_response_error"`
	proxyStatusConnFailed    = `error="connection_failed"`
)

var (
	// relayDialer is the relay transport's underlying dialer.
	relayDialer = &net.Dialer{KeepAlive: config.DefaultTCPKeepAlivePeriod}

	errHopInvalid   = errors.New("invalid routing parameter")
	errHopLoop      = errors.New("routing loop")
	errTargetDenied = errors.New("target denied by relay policy")
)

// relayTargetContext pins the target hostname into ctx.
func relayTargetContext(ctx context.Context, host string) context.Context {
	return context.WithValue(ctx, relayTargetKey{}, host)
}

// serveRelay forwards a sealed query to the target without ever seeing the
// plaintext: validate the routing, enforce the destination and port
// policies, rebuild the next hop from the validated values only, and stream
// the target's response back with its Proxy-Status trailer parameter.
func (s *Service) serveRelay(w http.ResponseWriter, r *http.Request, f *familyState) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.rejectRelay(w, http.StatusMethodNotAllowed, proxyStatusRequestError, "only POST is allowed")
		return
	}
	if !odoh.IsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
		s.rejectRelay(w, http.StatusUnsupportedMediaType, proxyStatusRequestError, "only contentType oblivious-dns-message allowed")
		return
	}
	target, err := parseRelayTarget(r.URL.RawQuery, r.Host)
	if err != nil {
		status, msg := http.StatusBadRequest, "invalid targethost or targetpath"
		if errors.Is(err, errHopLoop) {
			// 508 Loop Detected — the request names this relay as its own
			// target, which an oDoH chain must never do.
			status, msg = http.StatusLoopDetected, "routing loop detected"
		}
		s.rejectRelay(w, status, proxyStatusRequestError, msg)
		return
	}
	// Target-port policy: the relay dials TLS to whatever port the client
	// names, so an unrestricted list doubles as a public-internet port
	// prober — the same gap the DNSCrypt anonymized relay closes with
	// allowed_ports.  Fail-closed: DefaultODoHRelayAllowPorts (443) unless
	// the operator configures relay_allow_ports.
	if !f.allowsTargetPort(target.port) {
		s.rejectRelay(w, http.StatusForbidden, proxyStatusRequestDenied, "target port denied by relay policy")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		s.rejectRelay(w, http.StatusRequestEntityTooLarge, proxyStatusRequestError, "query body too large")
		return
	}
	if len(body) == 0 {
		s.rejectRelay(w, http.StatusBadRequest, proxyStatusRequestError, "empty request body")
		return
	}

	// The forwarded URL is pinned to an address THIS relay resolved and
	// validated — never the raw client string.  The client-named hostname
	// rides the request context into the transport's dialer, which keeps it
	// as the TLS ServerName (certificate verification and SNI stay bound to
	// the name the client chose while the connection itself can only reach
	// the address the destination policy approved).
	dialIP, err := s.resolveTarget(r.Context(), target.name, f)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH relay target %s denied: %v", target.host, err)
		}
		if errors.Is(err, errTargetDenied) {
			s.rejectRelay(w, http.StatusForbidden, proxyStatusRequestDenied, "target denied by relay policy")
		} else {
			s.rejectRelay(w, http.StatusBadGateway, proxyStatusConnFailed, "failed to resolve target")
		}
		return
	}
	next := &url.URL{Scheme: "https", Host: net.JoinHostPort(dialIP.String(), strconv.Itoa(target.port)), Path: target.path}
	//nolint:gosec // G704: forwarding to the client-named target IS the oDoH relay contract (RFC 9230 §4.1); the URL host is the relay-validated address, the hostname rides the dial context for certificate verification, and the payload is HPKE ciphertext this relay cannot read.
	// targetName is the bare hostname — a port-suffixed name breaks the
	// handshake.
	req, err := http.NewRequestWithContext(relayTargetContext(r.Context(), target.name), http.MethodPost, next.String(), bytes.NewReader(body))
	if err != nil {
		s.rejectRelay(w, http.StatusBadRequest, proxyStatusRequestError, "invalid targethost or targetpath")
		return
	}
	req.Header.Set("Content-Type", config.MimeTypeODOH)
	req.Header.Set("Accept", config.MimeTypeODOH)
	req.Header.Set("Cache-Control", relayCacheControl)
	req.Header.Set("User-Agent", config.DefaultProjectName+"/"+config.DefaultVersion)

	//nolint:gosec // G704: see the request-construction note above.
	resp, err := f.relayClient.Do(req)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: oDoH relay forward to %s failed: %v", next.Host, err)
		}
		if errors.Is(err, errTargetDenied) {
			s.rejectRelay(w, http.StatusForbidden, proxyStatusRequestDenied, "target denied by relay policy")
			return
		}
		s.rejectRelay(w, http.StatusBadGateway, proxyStatusConnFailed, "failed to reach target")
		return
	}
	defer func() { _ = resp.Body.Close() }()

	// RFC 9230 §4.3: the target's status reaches the client unmodified — a
	// 401 from a rotated target key must trigger a config refetch — and
	// successful responses carry the oDoH media type.
	proxyStatus := "received-status=" + strconv.Itoa(resp.StatusCode)
	if !odoh.IsMediaType(resp.Header.Get("Content-Type"), config.MimeTypeODOH) {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			s.rejectRelay(w, http.StatusBadGateway, proxyStatusResponseError, "target response missing oblivious content type")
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
	h.Set("Cache-Control", relayCacheControl)
	h.Set("Proxy-Status", proxyStatus)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, config.DefaultDOHMaxRequestSize+512))
}

// rejectRelay answers a relay rejection with its Proxy-Status error
// parameter (RFC 9230 §4.1 requires one on every 4xx).
func (s *Service) rejectRelay(w http.ResponseWriter, status int, proxyStatus, msg string) {
	w.Header().Set("Proxy-Status", proxyStatus)
	http.Error(w, msg, status)
}

// newRelayClient builds family f's relay forwarding client.  Target
// certificates are verified against system roots unless the operator opted
// out for private or self-signed targets; the URL host is the
// relay-validated address (resolveTarget), and DialTLSContext restores the
// client-named hostname as the TLS ServerName so verification and SNI stay
// bound to that name.  Redirects are never followed — a relay that followed
// one would re-send the query to a host the client never named.
func (s *Service) newRelayClient(f *familyState) *http.Client {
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
			return s.dialRelay(f, ctx, network, addr)
		},
		ReadBufferSize:         32 << 10,
		MaxResponseHeaderBytes: 1 << 16,
	}
	// The handshake clones the transport's TLS config (trust roots, verify
	// mode, InsecureSkipVerify) and adds the client-named hostname from the
	// request context as ServerName — the URL host is the relay-validated
	// address and can never carry that name.
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		name, _ := ctx.Value(relayTargetKey{}).(string)
		cfg := tr.TLSClientConfig.Clone()
		if name != "" {
			cfg.ServerName = name
		}
		conn, err := s.dialRelay(f, ctx, network, addr)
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

// dialRelay is family f's relay transport dialer.  Unless private targets
// are allowed, it enforces the destination policy after name resolution — a
// public hostname resolving to a private address must not reach internal
// services (the DNSCrypt anonymized-relay gate, applied at dial time).
func (s *Service) dialRelay(f *familyState, ctx context.Context, network, addr string) (net.Conn, error) {
	if err := denyNonPublic(ctx, addr, f.relayAllowPrivate); err != nil {
		return nil, err
	}
	return resolv.Default.DialContext(ctx, network, addr, relayDialer)
}

// denyNonPublic rejects addr when it is, or resolves to, a denied target:
// the shared gate's always-on half (link-local, special-use) for every
// dial, the private half additionally without the opt-in.
func denyNonPublic(ctx context.Context, addr string, allowPrivate bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := config.CheckRelayTarget(ip.Unmap(), allowPrivate); err != nil {
			return errors.Join(errTargetDenied, err)
		}
		return nil
	}
	ips, err := resolv.Default.LookupHost(ctx, host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: %s resolves to no address", errTargetDenied, host)
	}
	for _, ip := range ips {
		a, _ := netip.AddrFromSlice(ip) // an unparsable slice yields the invalid Addr, which is denied
		if err := config.CheckRelayTarget(a.Unmap(), allowPrivate); err != nil {
			return errors.Join(errTargetDenied, err)
		}
	}
	return nil
}

// checkHopAddr applies the shared relay destination policy
// (config.CheckRelayTarget): the same gate the DNSCrypt anonymized relay
// runs — special-use ranges and link-local are denied even under the
// private-targets opt-in, so the two relay roles cannot drift.
func checkHopAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if err := config.CheckRelayTarget(ip, false); err != nil {
		return errors.Join(errTargetDenied, err)
	}
	return nil
}

// resolveTarget resolves the target host and applies the destination
// policy to every resolved address (public unicast only, unless the relay
// opted in to private targets).  Returns the address the forward may dial.
// name is the bare hostname — parseRelayTarget already stripped the port.
func (s *Service) resolveTarget(ctx context.Context, name string, f *familyState) (netip.Addr, error) {
	allowPrivate := f.relayAllowPrivate
	if name == "" {
		return netip.Addr{}, fmt.Errorf("%w: empty target host", errTargetDenied)
	}
	// blacklisted applies the operator's deny list to every candidate —
	// the shared RelayPolicy's blacklisted_ips, identical to the DNSCrypt
	// relay's gate and never relaxed by the private-targets opt-in.
	blacklisted := func(ip netip.Addr) bool {
		for _, pfx := range f.relayBlacklist {
			if pfx.Contains(ip.Unmap()) {
				return true
			}
		}
		return false
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		if err := config.CheckRelayTarget(ip.Unmap(), allowPrivate); err != nil {
			return netip.Addr{}, errors.Join(errTargetDenied, err)
		}
		if blacklisted(ip.Unmap()) {
			return netip.Addr{}, fmt.Errorf("%w: %s is blacklisted", errTargetDenied, ip)
		}
		return ip, nil
	}
	ips, err := resolv.Default.LookupHost(ctx, name)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolving target %s: %w", name, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s resolves to no address", errTargetDenied, name)
	}
	for _, ip := range ips {
		a, _ := netip.AddrFromSlice(ip)
		if err := config.CheckRelayTarget(a.Unmap(), allowPrivate); err != nil {
			continue
		}
		if blacklisted(a.Unmap()) {
			continue
		}
		return a, nil
	}
	return netip.Addr{}, fmt.Errorf("%w: %s resolves to no permitted address", errTargetDenied, name)
}

// parseRelayTarget validates the routing query of a relay request: exactly
// the targethost and targetpath parameters, nothing else — repeated
// parameters, unknown names, empty segments (a trailing "&"), and
// percent-encoded parameter names are all rejected as the non-conforming
// client they are (the template contract is {?targethost,targetpath}, RFC
// 9230 §4.1; url.ParseQuery's leniency toward malformed pairs is not
// honored).  self is the authority the client used to reach this relay — a
// request naming it again is a loop.  The routing is parsed once into the
// relayTarget fields every later stage reads (port policy, dial address,
// TLS ServerName); a bracketed non-IP host loses its brackets and is
// forwarded as the name.
func parseRelayTarget(rawQuery, self string) (relayTarget, error) {
	var hostParam, path string
	params := 0
	unescapeErr := error(nil)
	for pair := range strings.SplitSeq(rawQuery, "&") {
		key, value, _ := strings.Cut(pair, "=")
		params++
		switch key {
		case "targethost":
			hostParam, unescapeErr = url.QueryUnescape(value)
		case "targetpath":
			path, unescapeErr = url.QueryUnescape(value)
		default:
			return relayTarget{}, errHopInvalid
		}
		if unescapeErr != nil {
			return relayTarget{}, errHopInvalid
		}
	}
	if params != 2 {
		return relayTarget{}, errHopInvalid
	}
	host, name, port, err := parseHopHost(hostParam)
	if err != nil || !validTargetPath(path) {
		return relayTarget{}, errHopInvalid
	}
	if self != "" && hopAuthority(host) == hopAuthority(self) {
		return relayTarget{}, errHopLoop
	}
	return relayTarget{host: host, name: name, port: port, path: path}, nil
}

// hopAuthority normalizes a routing host to its URL authority: lower-cased
// host plus effective port.
func hopAuthority(host string) string {
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		h, p = strings.Trim(host, "[]"), config.DefaultODoHPort
	}
	return net.JoinHostPort(strings.ToLower(h), p)
}

// parseHopHost validates a routing host — DNS name, IP literal, or either
// with a port — and returns it in canonical URL form plus its bare hostname
// and effective port (default 443, RFC 9230 §4.1).  Only these shapes pass,
// so no userinfo or delimiter can smuggle a different URL past the routing
// checks.  An empty host reports errHopInvalid.
func parseHopHost(host string) (canonical, name string, port int, err error) {
	if host == "" || len(host) > maxHopHostLen {
		return "", "", 0, errHopInvalid
	}
	name, portStr := host, ""
	if h, p, splitErr := net.SplitHostPort(host); splitErr == nil {
		n, atoiErr := strconv.Atoi(p)
		if atoiErr != nil || n < 1 || n > 65535 || h == "" {
			return "", "", 0, errHopInvalid
		}
		name, portStr = h, p
		port = n
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	if ip, parseErr := netip.ParseAddr(name); parseErr == nil {
		switch {
		case portStr != "":
			return net.JoinHostPort(name, portStr), name, port, nil
		case ip.Is6():
			return net.JoinHostPort(ip.String(), config.DefaultODoHPort), ip.String(), config.DefaultODoHRelayAllowPorts[0], nil
		default:
			return host, name, config.DefaultODoHRelayAllowPorts[0], nil
		}
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 {
			return "", "", 0, errHopInvalid
		}
		for _, c := range label {
			switch {
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '-':
			default:
				return "", "", 0, errHopInvalid
			}
		}
	}
	if portStr == "" {
		port = config.DefaultODoHRelayAllowPorts[0]
	}
	return host, name, port, nil
}

// validTargetPath validates a routing path parameter: rooted, bounded, and
// without traversal segments.
func validTargetPath(path string) bool {
	if path == "" || len(path) > maxTargetPathLen || !strings.HasPrefix(path, "/") {
		return false
	}
	return !slices.Contains(strings.Split(path, "/"), "..")
}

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
	"zjdns/internal/resolv"
)

// odohTarget is the validated routing of one relay request: a URL host
// (host[:port]) and an absolute path.
type odohTarget struct {
	host string
	path string
}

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

	errODoHHopEmpty     = errors.New("odoh: empty hop")
	errODoHHopInvalid   = errors.New("odoh: invalid routing parameter")
	errODoHHopLoop      = errors.New("odoh: routing loop")
	errODoHTargetDenied = errors.New("odoh: target denied by relay policy")
)

// serveODoHRelay forwards a sealed query to the target without ever seeing
// the plaintext (RFC 9230 §4.1 proxy behavior).  The request is rebuilt from
// scratch for the target — no client header is carried (§4.5) — and a
// response body is relayed only when it carries the oDoH media type.
func (s *Server) serveODoHRelay(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.rejectODoHRelay(w, http.StatusMethodNotAllowed, odohProxyStatusRequestError, "only POST is allowed")
		return
	}
	if !odohIsMediaType(r.Header.Get("Content-Type"), config.MimeTypeODOH) {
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		s.rejectODoHRelay(w, http.StatusRequestEntityTooLarge, odohProxyStatusRequestError, "query body too large")
		return
	}
	if len(body) == 0 {
		s.rejectODoHRelay(w, http.StatusBadRequest, odohProxyStatusRequestError, "empty request body")
		return
	}

	next := &url.URL{Scheme: "https", Host: target.host, Path: target.path}
	//nolint:gosec // G704: forwarding to the client-named target IS the oDoH relay contract (RFC 9230 §4.1); the route is validated above, the destination policy is enforced at dial time, and the payload is HPKE ciphertext this relay cannot read.
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, next.String(), bytes.NewReader(body))
	if err != nil {
		s.rejectODoHRelay(w, http.StatusBadRequest, odohProxyStatusRequestError, "invalid targethost or targetpath")
		return
	}
	req.Header.Set("Content-Type", config.MimeTypeODOH)
	req.Header.Set("Accept", config.MimeTypeODOH)
	req.Header.Set("Cache-Control", odohRelayCacheControl)
	req.Header.Set("User-Agent", config.DefaultProjectName+"/"+config.DefaultVersion)

	//nolint:gosec // G704: see the request-construction note above.
	resp, err := s.odohRelayClient.Do(req)
	if err != nil {
		log.Debugf("TLS: oDoH relay forward to %s failed: %v", next.Host, err)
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
	if !odohIsMediaType(resp.Header.Get("Content-Type"), config.MimeTypeODOH) {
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

// newODoHRelayClient builds the relay's forwarding client.  Target
// certificates are verified against system roots unless the operator opted
// out for private or self-signed targets; the destination policy runs at
// dial time.  Redirects are never followed — a relay that followed one would
// re-send the query to a host the client never named.
func (s *Server) newODoHRelayClient() *http.Client {
	tlsConfig := &stdtls.Config{}
	if s.cfg.ODoHRelaySkipTLSVerify {
		//nolint:gosec // G402: explicit operator opt-in for targets serving private or self-signed certificates; client privacy does not depend on this hop (HPKE ciphertext only)
		tlsConfig.InsecureSkipVerify = true
	}
	return &http.Client{
		Timeout: config.DefaultDNSQueryTimeout,
		Transport: &http.Transport{
			ForceAttemptHTTP2:      true,
			DisableCompression:     true,
			MaxIdleConns:           config.DefaultMaxIdleConns,
			MaxIdleConnsPerHost:    config.DefaultMaxIdleConnsPerHost,
			IdleConnTimeout:        config.DefaultHTTPIdleConnTimeout,
			TLSClientConfig:        tlsConfig,
			DialContext:            s.dialODoHRelay,
			ReadBufferSize:         32 << 10,
			MaxResponseHeaderBytes: 1 << 16,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// dialODoHRelay is the relay transport's dialer.  Unless private targets are
// allowed, it enforces the destination policy after name resolution — a
// public hostname resolving to a private address must not reach internal
// services (the DNSCrypt anonymized-relay gate, applied at dial time).
func (s *Server) dialODoHRelay(ctx context.Context, network, addr string) (net.Conn, error) {
	if !s.odohRelayAllowPrivate {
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

// odohIsMediaType reports whether a Content-Type header names mediaType,
// tolerating case and parameters.
func odohIsMediaType(value, mediaType string) bool {
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = value[:i]
	}
	return strings.EqualFold(strings.TrimSpace(value), mediaType)
}

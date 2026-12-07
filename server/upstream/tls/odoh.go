// Oblivious DoH (RFC 9230) upstream client: HPKE-sealed queries POSTed as
// application/oblivious-dns-message, directly to the target or through a
// relay URI template.  Target key configs are discovered at
// /.well-known/odohconfigs and cached; a 401 (rotated target key) refetches
// and retries once with a fresh seal.  The seal/open and discovery logic is
// record-layer agnostic: the hops ride TLS by default, and the TLCP client
// supplies its own HTTP transport for oDoH over TLCP (ExecuteODoHWith).

package tls

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/odoh"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// odohEndpoint is the immutable per-upstream oDoH request target: the parsed
// target URL, the expanded relay URL (nil = POST directly to the target),
// the transport-cache key of the POST hop, the base eTLS config, and the
// HTTP-transport wiring of the hops — all built once per UpstreamServer,
// never per query.
type odohEndpoint struct {
	url *url.URL // the oDoH target (config discovery + direct POSTs)
	// name is the verification name of the target: server_name when set,
	// else the URL hostname.
	name string
	// postURL is where queries are POSTed — the relay when configured, else
	// the target.  postName is that hop's verification name: server_name
	// names the target alone, so a relay is verified as its own hostname.
	postURL  *url.URL
	postName string
	eTLSCfg  *eTLS.Config
	// transport carries the oDoH HTTP hops (target config discovery, POSTs)
	// for this upstream.  For HTTP/3 it owns the stdlib TLS config and its
	// verify closure — building it here, once, keeps them off the query path.
	transport odohTransport
}

// odohTransport carries the oDoH HTTP hops — target config discovery,
// direct POSTs, relay POSTs.  invalidate is nil when the transport keeps no
// connection pool to drop; retryable is nil for the HTTP/2 failure policy.
type odohTransport struct {
	newClient  func(host, name string) *http.Client
	invalidate func(host, name string, client *http.Client)
	retryable  func(error) bool
}

// odohConfigEntry is a cached target key config with its fetch time and the
// freshness lifetime the target advertised via Cache-Control (the discovery
// endpoint is out of RFC 9230 scope, so honoring its caching semantics is
// how faster-rotating targets stay coherent without waiting out a fixed
// TTL).  The HPKE artifacts are prepared once — sealing per query then
// skips the suite assembly, KEM key parse, and key_id derivation.
type odohConfigEntry struct {
	prepared odoh.PreparedConfig
	fetched  time.Time
	ttl      time.Duration
}

// errODoHKeyRejected marks the RFC 9230 §8 unknown-key_id rejection (HTTP
// 401): the cached target config is stale and must be refetched.
var errODoHKeyRejected = errors.New("target rejected key id (401)")

// expiry reports when the entry must be refetched: the target's advertised
// max-age clamped to sane bounds, falling back to DefaultODoHConfigTTL when
// the target sent no (parseable) Cache-Control.
func (e *odohConfigEntry) expiry() time.Duration {
	if e.ttl <= 0 {
		return config.DefaultODoHConfigTTL
	}
	return min(max(e.ttl, config.DefaultODoHConfigTTLMin), config.DefaultODoHConfigTTLMax)
}

// shouldRetry reports whether err is a transport failure worth a fresh
// client.
func (t odohTransport) shouldRetry(err error) bool {
	if t.retryable != nil {
		return t.retryable(err)
	}
	return shouldRetryHTTP(err)
}

// ExecuteODoH performs an Oblivious DoH exchange: seal the query under the
// target's HPKE public key, POST it through the relay (or directly), and
// open the encrypted answer.  The client-hop transport follows the
// upstream's protocol — eTLS for odoh, HTTP/3 for odoh3 (RFC 9230 is
// HTTP-version independent, so oDoH rides DoH3 where the target publishes
// it).  A 401 from the target (rotated key config) invalidates the cache,
// refetches, and retries once.  odoh-tlcp takes ExecuteODoHWith.
func (c *Client) ExecuteODoH(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	return c.executeODoH(ctx, msg, server, c.odohTransportFor(server))
}

// ExecuteODoHWith is ExecuteODoH with the HTTP transport of the client hops
// supplied by the caller: newClient returns the cached client for host (URL
// host:port), verifying the peer as name.  The TLCP client uses it to carry
// oDoH over TLCP.
func (c *Client) ExecuteODoHWith(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, newClient func(host, name string) *http.Client) (*dns.Msg, error) {
	return c.executeODoH(ctx, msg, server, func(*odohEndpoint) odohTransport {
		return odohTransport{newClient: newClient}
	})
}

// odohTransportFor resolves an upstream's client-hop transport kind — the
// one constructor both the query path and the warm-up prefetch take, so a
// transport is only ever built through it.
func (c *Client) odohTransportFor(server *config.UpstreamServer) func(*odohEndpoint) odohTransport {
	switch server.Protocol {
	case config.ProtoODOH3:
		return func(*odohEndpoint) odohTransport { return c.odohHTTP3Transport(server) }
	default:
		return func(ep *odohEndpoint) odohTransport { return c.tlsODOHTransport(server, ep.eTLSCfg) }
	}
}

// executeODoH is the transport-independent oDoH exchange.  mkTransport
// builds the endpoint's HTTP hops at endpoint-construction time (once per
// upstream; the cached endpoint ignores it).
func (c *Client) executeODoH(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, mkTransport func(*odohEndpoint) odohTransport) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	ep, err := c.odohEndpointFor(server, mkTransport)
	if err != nil {
		return nil, err
	}
	targetCfg, err := c.odohConfigFor(ctx, ep, server)
	if err != nil {
		return nil, fmt.Errorf("fetch target configs: %w", err)
	}

	// RFC 8484-style pack: Msg.Data carries the wire with a 2-byte length
	// prefix — the oDoH payload is the bare message.  Repacked on every
	// attempt so MQTYPE optionless retries see the current message.
	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	wire := msg.Data[dns.MsgPrefixSize:]

	resp, err := c.odohExchange(ctx, ep, targetCfg, wire)
	if errors.Is(err, errODoHKeyRejected) {
		// RFC 9230 §8 step 1: the target no longer knows our key_id — its
		// configs rotated.  Refetch and re-seal (fresh HPKE per attempt).
		log.Debugf("UPSTREAM: oDoH target %s rejected key id, refetching configs", ep.url.Host)
		c.odohConfigs.Delete(ep.url.Host)
		targetCfg, err = c.odohConfigFor(ctx, ep, server)
		if err != nil {
			return nil, fmt.Errorf("refetch target configs: %w", err)
		}
		resp, err = c.odohExchange(ctx, ep, targetCfg, wire)
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// tlsODOHTransport is the default transport: the cached DoH HTTP clients,
// keyed by host, verification name, and proxy, dialing eTLS.  invalidate
// drops a client whose connections went stale so the next newClient rebuilds
// it.
func (c *Client) tlsODOHTransport(server *config.UpstreamServer, tlsConfig *eTLS.Config) odohTransport {
	return odohTransport{
		newClient: func(host, name string) *http.Client {
			return c.createDOHClient(host, name, server.SkipTLSVerify, server.Proxy, tlsConfig)
		},
		invalidate: func(host, name string, client *http.Client) {
			if c.dohTransports == nil || !c.dohTransports.CompareAndDelete(transportKey(host, name, server.SkipTLSVerify, server.Proxy), client) {
				return
			}
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		},
	}
}

// odohHTTP3Transport carries the oDoH hops over QUIC: the cached DoH3
// clients keyed by host, verification name, and proxy.  QUIC connection
// failures — idle timeout, stateless reset, 0-RTT rejection — are retried on
// a rebuilt client, as ExecuteHTTP3 does.
func (c *Client) odohHTTP3Transport(server *config.UpstreamServer) odohTransport {
	tlsConfig := c.stdTLSConfig(server)
	key := func(host, name string) string {
		return "odoh:" + transportKey(host, name, server.SkipTLSVerify, server.Proxy)
	}
	return odohTransport{
		newClient: func(host, name string) *http.Client {
			tlsCfg := tlsConfig.Clone()
			tlsCfg.ServerName = name
			return c.createDOH3Client(key(host, name), host, server.Proxy, tlsCfg)
		},
		invalidate: func(host, name string, client *http.Client) {
			if c.doh3Transports == nil || !c.doh3Transports.CompareAndDelete(key(host, name), client) {
				return
			}
			if t, ok := client.Transport.(*http3Transport); ok {
				_ = t.Close()
			}
		},
		retryable: func(err error) bool { return isQUICRetryable(err) || shouldRetryHTTP(err) },
	}
}

// odohExchange performs one sealed POST exchange against the POST hop.  Each
// attempt re-seals the query and rebuilds the request — a fresh HPKE context
// per attempt (each query carries its own nonce, RFC 9230 §6.2) and a fresh
// body (a consumed request body cannot be resent).  A transient transport
// failure recreates the transport and retries — same policy as ExecuteHTTPS;
// decode-class failures and caller-side timeouts never retry.  Both the
// original and the final failure travel in the returned error (errors.Join)
// — the retry's error describes the retry's failure, not the query.
func (c *Client) odohExchange(ctx context.Context, ep *odohEndpoint, targetCfg *odoh.PreparedConfig, wire []byte) (*dns.Msg, error) {
	transport := ep.transport
	client := transport.newClient(ep.postURL.Host, ep.postName)
	exchangeErr := error(nil)
	for attempt := 0; ; attempt++ {
		qmsg, qctx, err := odoh.SealQueryPrepared(wire, targetCfg)
		if err != nil {
			return nil, fmt.Errorf("seal query: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.postURL.String(), bytes.NewReader(qmsg.Marshal()))
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", config.MimeTypeODOH)
		req.Header.Set("Accept", config.MimeTypeODOH)
		req.Header.Set("User-Agent", "")

		httpResp, err := client.Do(req)
		if err == nil {
			var out *dns.Msg
			out, err = c.decodeODoHResponse(qctx, httpResp)
			if err == nil {
				return out, nil
			}
		}
		exchangeErr = errors.Join(exchangeErr, err)
		// The final attempt, a decode-class failure, or a caller-side
		// timeout ends the exchange with everything observed so far.
		if attempt >= config.DefaultSecureTransportRetries || !transport.shouldRetry(err) {
			return nil, exchangeErr
		}
		if transport.invalidate != nil {
			transport.invalidate(ep.postURL.Host, ep.postName, client)
		}
		client = transport.newClient(ep.postURL.Host, ep.postName)
	}
}

// decodeODoHResponse validates the HTTP envelope and opens the encrypted
// answer (RFC 9230 §4.3/§7: only responses with the oDoH content type are
// considered).
func (c *Client) decodeODoHResponse(qctx *odoh.QueryContext, httpResp *http.Response) (*dns.Msg, error) {
	defer func() { _ = httpResp.Body.Close() }()
	switch {
	case httpResp.StatusCode == http.StatusUnauthorized:
		return nil, errODoHKeyRejected
	case httpResp.StatusCode < 200 || httpResp.StatusCode > 299:
		return nil, fmt.Errorf("HTTP status: %d", httpResp.StatusCode)
	case !odoh.IsMediaType(httpResp.Header.Get("Content-Type"), config.MimeTypeODOH): // RFC 9230 §4.3
		return nil, fmt.Errorf("response content-type %q", httpResp.Header.Get("Content-Type"))
	}

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, config.DefaultDOHMaxRequestSize+512))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	rmsg, err := odoh.ParseMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	wire, err := qctx.OpenResponse(rmsg)
	if err != nil {
		return nil, fmt.Errorf("open response: %w", err)
	}
	out := new(dns.Msg)
	// The fork-style Msg.Data carries the 2-byte length prefix — rebuild it
	// around the bare oDoH plaintext before Unpack.
	out.Data = make([]byte, 0, dns.MsgPrefixSize+len(wire))
	out.Data = binary.BigEndian.AppendUint16(out.Data, uint16(len(wire))) //nolint:gosec // G115: RFC 9230 plaintext length is uint16-bounded
	out.Data = append(out.Data, wire...)
	if err := out.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack response: %w", err)
	}
	return out, nil
}

// odohConfigFor returns the target's cached key config, fetching it from
// /.well-known/odohconfigs on cache miss or expiry.  The fetch dials the
// TARGET directly (one unproxied anonymity break, matching routedns's
// client); queries still flow through the relay when configured.
func (c *Client) odohConfigFor(ctx context.Context, ep *odohEndpoint, server *config.UpstreamServer) (*odoh.PreparedConfig, error) {
	key := ep.url.Host
	if c.odohConfigs != nil {
		if e, ok := c.odohConfigs.Get(key); ok && time.Since(e.fetched) < e.expiry() {
			return &e.prepared, nil
		}
	}
	// Singleflight: concurrent misses share one fetch; the leader's result
	// (or error) serves the whole batch.
	entry, err, _ := c.odohConfigGroup.Do(ctx, key, func(fetchCtx context.Context) (*odohConfigEntry, error) {
		return c.fetchODoHConfig(fetchCtx, ep, server)
	})
	if err != nil {
		return nil, err
	}
	return &entry.prepared, nil
}

// fetchODoHConfig performs one /.well-known/odohconfigs GET and caches the
// prepared config.  Runs inside odohConfigFor's singleflight.
func (c *Client) fetchODoHConfig(ctx context.Context, ep *odohEndpoint, server *config.UpstreamServer) (*odohConfigEntry, error) {
	cfgURL := *ep.url
	cfgURL.Path = config.DefaultODoHConfigsPath
	cfgURL.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfgURL.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", config.MimeTypeODOHConfigs)
	req.Header.Set("User-Agent", "")

	client := ep.transport.newClient(ep.url.Host, ep.name)
	httpResp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", cfgURL.String(), err)
	}
	defer func() { _ = httpResp.Body.Close() }()
	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP status: %d", cfgURL.String(), httpResp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, config.DefaultDOHMaxRequestSize))
	if err != nil {
		return nil, fmt.Errorf("read configs: %w", err)
	}
	configs, err := odoh.ParseConfigs(raw)
	if err != nil {
		return nil, fmt.Errorf("parse configs from %s: %w", cfgURL.String(), err)
	}
	prepared, err := configs[0].Contents.Prepare()
	if err != nil {
		return nil, fmt.Errorf("prepare configs from %s: %w", cfgURL.String(), err)
	}
	entry := &odohConfigEntry{prepared: prepared, fetched: time.Now(), ttl: parseMaxAge(httpResp.Header.Get("Cache-Control"))}
	if c.odohConfigs != nil {
		c.odohConfigs.Set(ep.url.Host, entry)
	}
	log.Debugf("UPSTREAM: fetched oDoH configs from %s (key_id %x)", cfgURL.String(), entry.prepared.KeyID())
	return entry, nil
}

// odohEndpointFor returns the cached endpoint for server, building it on
// first use (pointer identity — see dohEndpointFor).  mkTransport wires the
// endpoint's HTTP hops at build time and is ignored for cached endpoints.
func (c *Client) odohEndpointFor(server *config.UpstreamServer, mkTransport func(*odohEndpoint) odohTransport) (*odohEndpoint, error) {
	if ep, ok := c.odohEndpoints.Get(server); ok {
		return ep, nil
	}
	parsedURL, err := url.Parse(server.Address)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("upstream %q must be an https URL with a host (got scheme %q)", server.Address, parsedURL.Scheme)
	}
	if parsedURL.Port() == "" {
		parsedURL.Host = net.JoinHostPort(parsedURL.Hostname(), config.DefaultODoHPort)
	}
	postURL := parsedURL
	if server.Relay != "" {
		expanded, err := expandODoHRelay(server.Relay, parsedURL)
		if err != nil {
			return nil, fmt.Errorf("relay template: %w (RFC 9230 §4.1)", err)
		}
		postURL = expanded
	}
	ep := &odohEndpoint{
		url:      parsedURL,
		name:     server.ServerName,
		postURL:  postURL,
		postName: postURL.Hostname(),
		eTLSCfg:  c.eTLSClientConfig(server),
	}
	// The transport builders read the endpoint's own fields — build the
	// struct first, wire the transport second.
	ep.transport = mkTransport(ep)
	if ep.name == "" {
		ep.name = parsedURL.Hostname()
	}
	if server.Relay == "" {
		ep.postName = ep.name
	}
	c.odohEndpoints.Set(server, ep)
	return ep, nil
}

// expandODoHRelay expands an RFC 9230 §4.1 relay URI template with the
// target's host and path.  Both canonical forms are supported: the query
// form "{?targethost,targetpath}" and the path form
// "{targethost}/{targetpath}".
func expandODoHRelay(tmpl string, targetURL *url.URL) (*url.URL, error) {
	// RFC 9230 §4.1: "Clients MUST ignore configurations that do not
	// conform to this template" — the structural pass runs before any
	// expansion so a non-conforming template fails at endpoint build time.
	if err := validateODoHRelayTemplate(tmpl); err != nil {
		return nil, err
	}

	// RFC 9230 §4.1 targethost is the target hostname; the port rides along
	// only when it is not the default (routedns's client sends hostname-only
	// targethost — 443 targets stay compatible everywhere, non-443 targets
	// need a relay that accepts host:port, as ZJDNS's own relay does).
	targetHost := targetURL.Hostname()
	if port := targetURL.Port(); port != "" && port != config.DefaultODoHPort {
		targetHost = net.JoinHostPort(targetHost, port)
	}
	targetPath := targetURL.Path
	if targetPath == "" {
		targetPath = config.DefaultODoHTargetPath
	}

	var b strings.Builder
	rest := tmpl
	for {
		open := strings.Index(rest, "{")
		if open < 0 {
			b.WriteString(rest)
			break
		}
		end := strings.Index(rest[open:], "}")
		if end < 0 {
			return nil, errors.New("unclosed template group")
		}
		b.WriteString(rest[:open])
		group := rest[open+1 : open+end]
		rest = rest[open+end+1:]
		queryForm := strings.HasPrefix(group, "?")
		if queryForm {
			group = group[1:]
		}
		var parts []string
		for v := range strings.SplitSeq(group, ",") {
			switch v {
			case "targethost":
				parts = append(parts, "targethost="+url.QueryEscape(targetHost))
			case "targetpath":
				parts = append(parts, "targetpath="+url.QueryEscape(targetPath))
			default:
				return nil, fmt.Errorf("unsupported variable %q (want targethost, targetpath)", v)
			}
		}
		if queryForm {
			b.WriteString("?")
			b.WriteString(strings.Join(parts, "&"))
		} else {
			// Path form: the validator guarantees each group carries exactly
			// one of the two variables.
			if len(parts) != 1 {
				return nil, errors.New("path-form group must hold a single variable")
			}
			b.WriteString(parts[0])
		}
	}
	expanded, err := url.Parse(b.String())
	if err != nil {
		return nil, fmt.Errorf("expanded relay %q: %w", b.String(), err)
	}
	if expanded.Scheme != "https" || expanded.Hostname() == "" {
		return nil, fmt.Errorf("expanded relay %q must be an https URL with a host", b.String())
	}
	if expanded.Port() == "" {
		expanded.Host = net.JoinHostPort(expanded.Hostname(), config.DefaultODoHPort)
	}
	return expanded, nil
}

// validateODoHRelayTemplate structurally checks a relay URI template against
// RFC 9230 §4.1: the template MUST contain both "targethost" and
// "targetpath" exactly once, MUST NOT contain any other variables, and the
// variables MUST be within the path or query components — a group in the
// authority or the fragment is non-conforming, as is a second query-form
// group (the expander joins only one "?").  Path-form groups hold a single
// variable, matching the expansion the caller performs.
func validateODoHRelayTemplate(tmpl string) error {
	// The fragment starts at the first "#"; the authority spans "scheme://"
	// up to the first "/" after it (the whole remainder when the template
	// has no path).
	fragmentStart := strings.IndexByte(tmpl, '#')
	authorityEnd := -1
	if schemeEnd := strings.Index(tmpl, "://"); schemeEnd >= 0 {
		authorityEnd = len(tmpl)
		if i := strings.IndexByte(tmpl[schemeEnd+3:], '/'); i >= 0 {
			authorityEnd = schemeEnd + 3 + i
		}
	}

	seen := make(map[string]bool, 2)
	queryGroups := 0
	for pos := 0; pos < len(tmpl); {
		open := strings.IndexByte(tmpl[pos:], '{')
		if open < 0 {
			break
		}
		pos += open
		end := strings.IndexByte(tmpl[pos:], '}')
		if end < 0 {
			return errors.New("unclosed template group")
		}
		end += pos
		switch {
		case fragmentStart >= 0 && pos >= fragmentStart:
			return errors.New("template group in the fragment component")
		case pos < authorityEnd:
			return errors.New("template group in the authority component")
		}
		group := tmpl[pos+1 : end]
		pos = end + 1

		queryForm := strings.HasPrefix(group, "?")
		if queryForm {
			group = group[1:]
			queryGroups++
			if queryGroups > 1 {
				return errors.New("multiple query-form groups")
			}
		} else if strings.Contains(group, ",") {
			return errors.New("path-form group must hold a single variable")
		}
		for v := range strings.SplitSeq(group, ",") {
			if v != "targethost" && v != "targetpath" {
				return fmt.Errorf("unsupported variable %q (want targethost, targetpath)", v)
			}
			if seen[v] {
				return fmt.Errorf("duplicate variable %q", v)
			}
			seen[v] = true
		}
	}
	if !seen["targethost"] || !seen["targetpath"] {
		return errors.New("template must contain targethost and targetpath exactly once each")
	}
	return nil
}

// parseMaxAge extracts the max-age directive from a Cache-Control header
// (RFC 9111 §4.2.1 — seconds, case-insensitive directive).  Returns 0 when
// the header is absent or malformed; the caller falls back to
// DefaultODoHConfigTTL for that.
func parseMaxAge(cacheControl string) time.Duration {
	for v := range strings.SplitSeq(cacheControl, ",") {
		directive := strings.TrimSpace(v)
		value, ok := strings.CutPrefix(directive, "max-age=")
		if !ok {
			continue
		}
		seconds, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || seconds < 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	return 0
}

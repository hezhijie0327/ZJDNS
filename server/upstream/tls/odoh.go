// Oblivious DoH (RFC 9230) upstream client: HPKE-sealed queries POSTed as
// application/oblivious-dns-message, directly to the target or through a
// relay URI template.  Target key configs are discovered at
// /.well-known/odohconfigs and cached; a 401 (rotated target key) refetches
// and retries once with a fresh seal.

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
// the transport-cache key of the POST hop, and the base eTLS config — all
// built once per UpstreamServer, never per query.
type odohEndpoint struct {
	url     *url.URL // the oDoH target (config discovery + direct POSTs)
	postURL *url.URL // where queries are POSTed (relay when set, else target)
	postKey string   // transport cache key for the POST hop
	eTLSCfg *eTLS.Config
}

// odohConfigEntry is a cached target key config with its fetch time.  The
// HPKE artifacts are prepared once — sealing per query then skips the suite
// assembly, KEM key parse, and key_id derivation.
type odohConfigEntry struct {
	prepared odoh.PreparedConfig
	fetched  time.Time
}

// errODoHKeyRejected marks the RFC 9230 §8 unknown-key_id rejection (HTTP
// 401): the cached target config is stale and must be refetched.
var errODoHKeyRejected = errors.New("odoh: target rejected key id (401)")

// ExecuteODoH performs an Oblivious DoH exchange: seal the query under the
// target's HPKE public key, POST it through the relay (or directly), and
// open the encrypted answer.  A 401 from the target (rotated key config)
// invalidates the cache, refetches, and retries once.
func (c *Client) ExecuteODoH(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("odoh: nil query message")
	}
	if server == nil {
		return nil, errors.New("odoh: nil server config")
	}
	ep, err := c.odohEndpointFor(server)
	if err != nil {
		return nil, err
	}
	targetCfg, err := c.odohConfigFor(ctx, ep, server)
	if err != nil {
		return nil, fmt.Errorf("odoh: fetch target configs: %w", err)
	}

	// RFC 8484-style pack: Msg.Data carries the wire with a 2-byte length
	// prefix — the oDoH payload is the bare message.  Repacked on every
	// attempt so MQTYPE optionless retries see the current message.
	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("odoh: pack: %w", err)
	}
	wire := msg.Data[dns.MsgPrefixSize:]

	resp, err := c.odohExchange(ctx, ep, server, targetCfg, wire)
	if errors.Is(err, errODoHKeyRejected) {
		// RFC 9230 §8 step 1: the target no longer knows our key_id — its
		// configs rotated.  Refetch and re-seal (fresh HPKE per attempt).
		log.Debugf("UPSTREAM: oDoH target %s rejected key id, refetching configs", ep.url.Host)
		c.odohConfigs.Delete(ep.url.Host)
		targetCfg, err = c.odohConfigFor(ctx, ep, server)
		if err != nil {
			return nil, fmt.Errorf("odoh: refetch target configs: %w", err)
		}
		resp, err = c.odohExchange(ctx, ep, server, targetCfg, wire)
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// odohExchange performs one sealed POST exchange against the endpoint.
func (c *Client) odohExchange(ctx context.Context, ep *odohEndpoint, server *config.UpstreamServer, targetCfg *odoh.PreparedConfig, wire []byte) (*dns.Msg, error) {
	qmsg, qctx, err := odoh.SealQueryPrepared(wire, targetCfg)
	if err != nil {
		return nil, fmt.Errorf("odoh: seal query: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.postURL.String(), bytes.NewReader(qmsg.Marshal()))
	if err != nil {
		return nil, fmt.Errorf("odoh: build request: %w", err)
	}
	req.Header.Set("Content-Type", config.MimeTypeODOH)
	req.Header.Set("Accept", config.MimeTypeODOH)
	req.Header.Set("User-Agent", "")

	client := c.createDOHClient(ep.postURL.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg)
	httpResp, err := client.Do(req)
	if err == nil {
		var out *dns.Msg
		out, err = c.decodeODoHResponse(qctx, httpResp)
		if err == nil {
			return out, nil
		}
	}
	// Transient transport failures recreate the transport and retry —
	// same policy as ExecuteHTTPS; caller-side timeouts never retry.
	for i := 0; err != nil && shouldRetryHTTP(err) && i < config.DefaultSecureTransportRetries; i++ {
		if c.dohTransports != nil && c.dohTransports.CompareAndDelete(ep.postKey, client) {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
		client = c.createDOHClient(ep.postURL.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg)
		httpResp, err2 := client.Do(req)
		if err2 != nil {
			break
		}
		var out *dns.Msg
		out, err = c.decodeODoHResponse(qctx, httpResp)
		if err == nil {
			return out, nil
		}
	}
	if err == nil {
		err = errors.New("odoh: exchange failed")
	}
	return nil, err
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
		return nil, fmt.Errorf("odoh: HTTP status: %d", httpResp.StatusCode)
	case !strings.HasPrefix(httpResp.Header.Get("Content-Type"), config.MimeTypeODOH):
		return nil, fmt.Errorf("odoh: response content-type %q", httpResp.Header.Get("Content-Type"))
	}

	raw, err := io.ReadAll(io.LimitReader(httpResp.Body, config.DefaultDOHMaxRequestSize+512))
	if err != nil {
		return nil, fmt.Errorf("odoh: read response: %w", err)
	}
	rmsg, err := odoh.ParseMessage(raw)
	if err != nil {
		return nil, fmt.Errorf("odoh: parse response: %w", err)
	}
	wire, err := qctx.OpenResponse(rmsg)
	if err != nil {
		return nil, fmt.Errorf("odoh: open response: %w", err)
	}
	out := new(dns.Msg)
	// The fork-style Msg.Data carries the 2-byte length prefix — rebuild it
	// around the bare oDoH plaintext before Unpack.
	out.Data = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...) //nolint:gosec // G115: RFC 9230 plaintext length is uint16-bounded
	if err := out.Unpack(); err != nil {
		return nil, fmt.Errorf("odoh: unpack response: %w", err)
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
		if e, ok := c.odohConfigs.Get(key); ok && time.Since(e.fetched) < config.DefaultODoHConfigTTL {
			return &e.prepared, nil
		}
	}

	cfgURL := *ep.url
	cfgURL.Path = config.DefaultODoHConfigPath
	cfgURL.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfgURL.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/ohttp-keys")
	req.Header.Set("User-Agent", "")

	client := c.createDOHClient(ep.url.Host, server.ServerName, server.SkipTLSVerify, server.Proxy, ep.eTLSCfg)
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
	entry := &odohConfigEntry{prepared: prepared, fetched: time.Now()}
	if c.odohConfigs != nil {
		c.odohConfigs.Set(key, entry)
	}
	log.Debugf("UPSTREAM: fetched oDoH configs from %s (key_id %x)", cfgURL.String(), entry.prepared.KeyID())
	return &entry.prepared, nil
}

// odohEndpointFor returns the cached endpoint for server, building it on
// first use (pointer identity — see dohEndpointFor).
func (c *Client) odohEndpointFor(server *config.UpstreamServer) (*odohEndpoint, error) {
	if ep, ok := c.odohEndpoints.Get(server); ok {
		return ep, nil
	}
	parsedURL, err := url.Parse(server.Address)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("odoh: upstream %q must be an https URL with a host (got scheme %q)", server.Address, parsedURL.Scheme)
	}
	if parsedURL.Port() == "" {
		parsedURL.Host = net.JoinHostPort(parsedURL.Hostname(), config.DefaultODoHPort)
	}
	postURL := parsedURL
	if server.Relay != "" {
		expanded, err := expandODoHRelay(server.Relay, parsedURL)
		if err != nil {
			return nil, fmt.Errorf("odoh: relay template: %w", err)
		}
		postURL = expanded
	}
	ep := &odohEndpoint{
		url:     parsedURL,
		postURL: postURL,
		postKey: transportKey(postURL.Host, server.ServerName, server.SkipTLSVerify, server.Proxy),
		eTLSCfg: c.eTLSClientConfig(server),
	}
	c.odohEndpoints.Set(server, ep)
	return ep, nil
}

// expandODoHRelay expands an RFC 9230 §4.1 relay URI template with the
// target's host and path.  Both canonical forms are supported: the query
// form "{?targethost,targetpath}" and the path form
// "{targethost}/{targetpath}".
func expandODoHRelay(tmpl string, targetURL *url.URL) (*url.URL, error) {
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
		targetPath = config.DefaultODoHQueryPath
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
	return expanded, nil
}

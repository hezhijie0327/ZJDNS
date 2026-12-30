// Package odoh is the Oblivious DoH (RFC 9230) upstream client: HPKE-sealed
// queries POSTed as application/oblivious-dns-message, directly to the
// target or through a relay URI template.  Target key configs are discovered
// at /.well-known/odohconfigs and cached; a 401 (rotated target key)
// refetches and retries once with a fresh seal.  The seal/open and discovery
// logic is record-layer agnostic: the HTTP hops are supplied by the wiring
// as transport builders (eTLS for odoh, HTTP/3 for odoh3, TLCP via
// ExecuteWith) — this package never imports a record-layer implementation.

package odoh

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
	"sync"
	"syscall"
	"time"
	"zjdns/config"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/odoh"
	"zjdns/internal/pending"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
	eTLS "gitlab.com/go-extension/tls"
)

// Endpoint is the immutable per-upstream ODoH request target: the parsed
// target URL, the expanded relay URL (nil = POST directly to the target),
// the transport-cache key of the POST hop, the base eTLS config, and the
// HTTP-transport wiring of the hops — all built once per UpstreamServer,
// never per query.
type Endpoint struct {
	url *url.URL // the ODoH target (config discovery + direct POSTs)
	// name is the verification name of the target: server_name when set,
	// else the URL hostname.
	name string
	// postURL is where queries are POSTed — the relay when configured, else
	// the target.  postName is that hop's verification name: server_name
	// names the target alone, so a relay is verified as its own hostname.
	postURL  *url.URL
	postName string
	ETLSCfg  *eTLS.Config
	// hop carries the ODoH HTTP hops (target config discovery, POSTs) for
	// this upstream.  For HTTP/3 it owns the stdlib TLS config and its
	// verify closure — building it here, once, keeps them off the query path.
	hop Hop
	// hopKind names the transport family hop was built for ("etls", "h3",
	// "tlcp"): the endpoint cache is keyed by *UpstreamServer alone, and
	// the TLCP line's ExecuteWith supplies a different builder than the
	// warm-up's — without the kind, the cached eTLS hop silently served
	// odoh-tlcp queries.  hopMu serializes the swap (an odoh and an
	// odoh-tlcp line can share one upstream entry).
	hopMu   sync.Mutex
	hopKind string
}

// Hop aliases the root hop shape: defined in server/transport so the Deps
// wiring slots can reference it without the root importing this package.

type (
	Hop = transport.Hop
	// configEntry is a cached target key config with its fetch time and the
	// freshness lifetime the target advertised via Cache-Control (the discovery
	// endpoint is out of RFC 9230 scope, so honoring its caching semantics is
	// how faster-rotating targets stay coherent without waiting out a fixed
	// TTL).  The HPKE artifacts are prepared once — sealing per query then
	// skips the suite assembly, KEM key parse, and key_id derivation.
	configEntry struct {
		prepared odoh.PreparedConfig
		fetched  time.Time
		ttl      time.Duration
	}
)

// HopBuilder builds one upstream's HTTP-hop transport: given the resolved
// endpoint it returns the Transport every hop (target-config GET, POSTs)
// rides.  The record layers supply builders — eTLS for odoh, HTTP/3 for
// odoh3 (both wired from the tls client), TLCP through ExecuteWith — this
// package defines the shape and never imports a record layer.
type HopBuilder func(*Endpoint) Hop

// Config wires the record layers into the ODoH client: HopFor resolves an
// upstream's builder by its protocol, ETLSConfig builds the base eTLS
// config the TLS-family endpoint carries.  All three are supplied by the
// wiring; the zero value is not usable.
type Config struct {
	HopFor     func(*config.UpstreamServer) HopBuilder
	ETLSConfig func(*config.UpstreamServer) *eTLS.Config
}

// Client performs Oblivious DoH exchanges over injected hop transports.
// It owns the per-upstream endpoint cache, the singleflighted target
// key-config fetches (RFC 9230 §5 discovery), and the config cache —
// none of the record-layer state.
type Client struct {
	cfg Config

	// endpoints caches the per-upstream endpoint keyed by *UpstreamServer
	// identity — see Endpoint.
	endpoints *lrumap.Map[*config.UpstreamServer, *Endpoint]
	// configGroup singleflights target key-config fetches: a burst of
	// first queries against one target must produce one GET
	// /.well-known/odohconfigs, not one per goroutine.
	configGroup *pending.ResultGroup[string, *configEntry]
	// configs caches fetched target key configs (RFC 9230 §5) by target
	// host, refreshed on expiry or a 401 rejection.
	configs *lrumap.Map[string, *configEntry]
}

// errKeyRejected marks the RFC 9230 §8 unknown-key_id rejection (HTTP
// 401): the cached target config is stale and must be refetched.
var errKeyRejected = errors.New("target rejected key id (401)")

// expiry reports when the entry must be refetched: the target's advertised
// max-age clamped to sane bounds, falling back to DefaultODoHConfigTTL when
// the target sent no (parseable) Cache-Control.
func (e *configEntry) expiry() time.Duration {
	if e.ttl <= 0 {
		return config.DefaultODoHConfigTTL
	}
	return min(max(e.ttl, config.DefaultODoHConfigTTLMin), config.DefaultODoHConfigTTLMax)
}

// New creates an ODoH client with the given record-layer wiring.
func New(cfg Config) *Client {
	return &Client{
		cfg:         cfg,
		endpoints:   lrumap.New[*config.UpstreamServer, *Endpoint](config.DefaultTransportMax * 2),
		configGroup: pending.NewResultGroup[string, *configEntry](),
		configs:     lrumap.New[string, *configEntry](config.DefaultTransportMax),
	}
}

// WarmUp pre-fetches the target's key configs so the first query skips the
// discovery GET (and, through a relay, the extra hop it would pay).  The
// configs are transport-independent, so the TLS-transport fetch of an
// odoh-tlcp or odoh3 upstream still serves their query path.
func (c *Client) WarmUp(ctx context.Context, server *config.UpstreamServer) {
	ep, err := c.EndpointFor(server, c.transportFor(server))
	if err != nil {
		log.Debugf("UPSTREAM: pre-warm ODoH parse %s: %v", server.Address, err)
		return
	}
	if _, err := c.odohConfigFor(ctx, ep, server); err != nil {
		log.Debugf("UPSTREAM: pre-warm ODoH configs %s: %v", server.Address, err)
		return
	}
	log.Debugf("UPSTREAM: pre-warmed ODoH for %s (POST %s)", server.Address, ep.postURL.Host)
}

// ShouldRetry reports whether err is a transient HTTP-transport failure
// worth recreating the client and retrying (timeouts, connection reset and
// friends) — the one policy the DoH, DoH3, and ODoH hop transports share.
func ShouldRetryHTTP(err error) bool {
	// Caller-side budgets never retry: a *url.Error wrapping a context
	// error reports Timeout() true, and a retry re-seals and fails
	// instantly on the same dead context.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	netErr, ok := errors.AsType[net.Error](err)
	if ok && netErr.Timeout() {
		return true
	}
	// Also retry on transient operation errors (connection reset, etc.).
	// net.OpError.Temporary is deprecated (Go 1.18) — check the underlying
	// syscall errors directly.
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT)
}

// hopShouldRetry reports whether err is a transport failure worth a fresh
// client.  A builder that supplies no retryable predicate gets the shared
// HTTP policy.
func hopShouldRetry(t Hop, err error) bool {
	if t.Retryable != nil {
		return t.Retryable(err)
	}
	return ShouldRetryHTTP(err)
}

// ExecuteODoH performs an Oblivious DoH exchange: seal the query under the
// target's HPKE public key, POST it through the relay (or directly), and
// open the encrypted answer.  The client-hop transport follows the
// upstream's protocol — eTLS for odoh, HTTP/3 for odoh3 (RFC 9230 is
// HTTP-version independent, so ODoH rides DoH3 where the target publishes
// it).  A 401 from the target (rotated key config) invalidates the cache,
// refetches, and retries once.  odoh-tlcp takes ExecuteWith.
func (c *Client) Execute(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	return c.executeODoH(ctx, msg, server, c.transportFor(server), c.hopKindFor(server))
}

// ExecuteWith is ExecuteODoH with the HTTP transport of the client hops
// supplied by the caller: newClient returns the cached client for host (URL
// host:port), verifying the peer as name.  The TLCP wiring uses it to carry
// ODoH over TLCP.
func (c *Client) ExecuteWith(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, newClient func(host, name string) *http.Client) (*dns.Msg, error) {
	return c.executeODoH(ctx, msg, server, func(*Endpoint) Hop {
		return Hop{NewClient: newClient}
	}, "tlcp")
}

// transportFor resolves an upstream's client-hop transport builder — the
// one constructor both the query path and the warm-up prefetch take, so a
// transport is only ever built through it.  The builders come from the
// wiring (Config.HopFor): eTLS for odoh, HTTP/3 for odoh3.
func (c *Client) transportFor(server *config.UpstreamServer) func(*Endpoint) Hop {
	return c.cfg.HopFor(server)
}

// executeODoH is the transport-independent ODoH exchange.  mkTransport
// builds the endpoint's HTTP hops at endpoint-construction time, and once
// more under hopMu when a cached endpoint's family differs (the swap) —
// the builders assemble closures only, never dial, so holding hopMu across
// one is safe; a builder that ever dialed would serialize that upstream's
// queries.
func (c *Client) executeODoH(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, mkTransport func(*Endpoint) Hop, kind string) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	ep, err := c.endpointFor(server, mkTransport, kind)
	if err != nil {
		return nil, err
	}
	targetCfg, err := c.odohConfigFor(ctx, ep, server)
	if err != nil {
		return nil, fmt.Errorf("fetch target configs: %w", err)
	}

	// RFC 8484-style pack: Msg.Data carries the wire with a 2-byte length
	// prefix — the ODoH payload is the bare message.  Packed once per
	// executeODoH call: the higher-level MQTYPE optionless retry re-enters
	// here (and sees the current message); the §8 key-rotation retry below
	// reuses the packed wire.
	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("pack: %w", err)
	}
	wire := msg.Data[dns.MsgPrefixSize:]

	resp, err := c.odohExchange(ctx, ep, targetCfg, wire)
	if errors.Is(err, errKeyRejected) {
		// RFC 9230 §8 step 1: the target no longer knows our key_id — its
		// configs rotated.  Refetch and re-seal (fresh HPKE per attempt).
		// Debug-gated: an adversarial target that always rejects key ids
		// drives this branch per query — the refetch loop must not become a
		// per-query log storm.
		if log.IsDebug() {
			log.Debugf("UPSTREAM: ODoH target %s rejected key id, refetching configs", ep.url.Host)
		}
		c.configs.Delete(ep.url.Host)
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

// odohExchange performs one sealed POST exchange against the POST hop.  Each
// attempt re-seals the query and rebuilds the request — a fresh HPKE context
// per attempt (each query carries its own nonce, RFC 9230 §6.2) and a fresh
// body (a consumed request body cannot be resent).  A transient transport
// failure recreates the transport and retries — same policy as ExecuteHTTPS;
// decode-class failures and caller-side timeouts never retry.  Both the
// original and the final failure travel in the returned error (errors.Join)
// — the retry's error describes the retry's failure, not the query.
func (c *Client) odohExchange(ctx context.Context, ep *Endpoint, targetCfg *odoh.PreparedConfig, wire []byte) (*dns.Msg, error) {
	// Copy under hopMu: endpointFor may rebuild ep.hop for another family
	// concurrently, and an unsynchronized read races that write.
	ep.hopMu.Lock()
	hop := ep.hop
	ep.hopMu.Unlock()
	client := hop.NewClient(ep.postURL.Host, ep.postName)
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
		req.Header.Set("Content-Type", config.MimeTypeODoH)
		req.Header.Set("Accept", config.MimeTypeODoH)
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
		if attempt >= config.DefaultSecureTransportRetries || !hopShouldRetry(hop, err) {
			return nil, exchangeErr
		}
		if hop.Invalidate != nil {
			hop.Invalidate(ep.postURL.Host, ep.postName, client)
		}
		client = hop.NewClient(ep.postURL.Host, ep.postName)
	}
}

// decodeODoHResponse validates the HTTP envelope and opens the encrypted
// answer (RFC 9230 §4.3/§7: only responses with the ODoH content type are
// considered).
func (c *Client) decodeODoHResponse(qctx *odoh.QueryContext, httpResp *http.Response) (*dns.Msg, error) {
	defer func() { _ = httpResp.Body.Close() }()
	switch {
	case httpResp.StatusCode == http.StatusUnauthorized:
		return nil, errKeyRejected
	case httpResp.StatusCode < 200 || httpResp.StatusCode > 299:
		return nil, fmt.Errorf("HTTP status: %d", httpResp.StatusCode)
	case !odoh.IsMediaType(httpResp.Header.Get("Content-Type"), config.MimeTypeODoH): // RFC 9230 §4.3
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
	// around the bare ODoH plaintext before Unpack.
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
func (c *Client) odohConfigFor(ctx context.Context, ep *Endpoint, server *config.UpstreamServer) (*odoh.PreparedConfig, error) {
	key := ep.url.Host
	if c.configs != nil {
		if e, ok := c.configs.Get(key); ok && time.Since(e.fetched) < e.expiry() {
			return &e.prepared, nil
		}
	}
	// Singleflight: concurrent misses share one fetch; the leader's result
	// (or error) serves the whole batch.
	entry, err, _ := c.configGroup.Do(ctx, key, func(fetchCtx context.Context) (*configEntry, error) {
		return c.fetchODoHConfig(fetchCtx, ep, server)
	})
	if err != nil {
		return nil, err
	}
	return &entry.prepared, nil
}

// fetchODoHConfig performs one /.well-known/odohconfigs GET and caches the
// prepared config.  Runs inside odohConfigFor's singleflight.
func (c *Client) fetchODoHConfig(ctx context.Context, ep *Endpoint, server *config.UpstreamServer) (*configEntry, error) {
	cfgURL := *ep.url
	cfgURL.Path = config.DefaultODoHConfigsPath
	cfgURL.RawQuery = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfgURL.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", config.MimeTypeODoHConfigs)
	req.Header.Set("User-Agent", "")

	// Copy under hopMu: the swap in endpointFor may rebuild ep.hop
	// concurrently.
	ep.hopMu.Lock()
	client := ep.hop.NewClient(ep.url.Host, ep.name)
	ep.hopMu.Unlock()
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
	entry := &configEntry{prepared: prepared, fetched: time.Now(), ttl: parseMaxAge(httpResp.Header.Get("Cache-Control"))}
	if c.configs != nil {
		c.configs.Set(ep.url.Host, entry)
	}
	if log.IsDebug() {
		log.Debugf("UPSTREAM: fetched ODoH configs from %s (key_id %x)", cfgURL.String(), entry.prepared.KeyID())
	}
	return entry, nil
}

// EndpointFor returns the cached endpoint for server, building it on
// first use (pointer identity — see dohEndpointFor).  mkTransport wires the
// endpoint's HTTP hops for the family hopKindFor derives; a cached endpoint
// whose hop was built for a different family is rebuilt from the caller's
// builder (see endpointFor).
func (c *Client) EndpointFor(server *config.UpstreamServer, mkTransport func(*Endpoint) Hop) (*Endpoint, error) {
	return c.endpointFor(server, mkTransport, c.hopKindFor(server))
}

// hopKindFor names the transport family the wiring's HopFor builds for this
// upstream — the warm-up and Execute share it, so their cached hop matches
// the query path's builder.
func (c *Client) hopKindFor(server *config.UpstreamServer) string {
	if server != nil && server.Protocol == config.ProtoODoH3 {
		return "h3"
	}
	return "etls"
}

func (c *Client) endpointFor(server *config.UpstreamServer, mkTransport func(*Endpoint) Hop, kind string) (*Endpoint, error) {
	if ep, ok := c.endpoints.Get(server); ok {
		ep.hopMu.Lock()
		if ep.hopKind != kind {
			// The cached hop came from a different transport family than
			// the caller's line — rebuild from the caller's builder, or the
			// line's transport choice is silently ignored (the eTLS hop
			// WarmUp built served odoh-tlcp queries).
			ep.hop = mkTransport(ep)
			ep.hopKind = kind
		}
		ep.hopMu.Unlock()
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
	ep := &Endpoint{
		url:      parsedURL,
		name:     server.ServerName,
		postURL:  postURL,
		postName: postURL.Hostname(),
	}
	if c.cfg.ETLSConfig != nil {
		ep.ETLSCfg = c.cfg.ETLSConfig(server)
	}
	// The transport builders read the endpoint's own fields — build the
	// struct first, wire the transport second.
	ep.hop = mkTransport(ep)
	ep.hopKind = kind
	if ep.name == "" {
		ep.name = parsedURL.Hostname()
	}
	if server.Relay == "" {
		ep.postName = ep.name
	}
	c.endpoints.Set(server, ep)
	return ep, nil
}

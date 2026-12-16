// Package dnscrypt implements the DNSCrypt v2 client protocol for encrypted
// DNS queries with optional post-quantum key exchange (X-Wing KEM).
package dnscrypt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pending"
	"zjdns/internal/pool"
	"zjdns/server/proxy"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
)

// Client executes encrypted DNS queries over the DNSCrypt v2 protocol.
type Client struct {
	cacheMu  sync.Mutex
	cache    *lrumap.Map[string, *State]
	getProxy func(*config.UpstreamServer) proxy.Dialer

	// stateGroup deduplicates concurrent certificate fetches per upstream —
	// a burst of cache-miss queries must not each re-fetch (see state()).
	stateGroup *pending.ResultGroup[string, *State]

	// udpPool reuses connected UDP sockets per upstream (see pool/udp.go).
	// Responses are routed by the client-nonce prefix echoed in the response
	// header; decryption (nonce half check) + message-ID checks in executeOnce
	// are the second line of defense against misrouted datagrams.  DNSCrypt
	// over TCP has no pool: one TCP connection per transaction
	// (draft-denis-dprive-dnscrypt §5.4.4 — client and resolver MUST close
	// the connection after the response).
	udpPool *connpool.UDPPool
}

// maxTCRetries bounds the relayed TC escalation loop (§5.4.2 item 2 grows the
// inner UDP padding target one doubling per truncated round); from the
// 512-byte minimum the 4096-byte transport cap is reached in 3 doublings, so
// 7 iterations leave generous headroom for concurrent-estimator interference.
const maxTCRetries = 7

// respBufPool reuses the per-query UDP response buffer. Decrypt copies the
// payload out (XchachaOpen allocates fresh), so the buffer is safe to return
// after Decrypt. Stored as *[]byte to avoid interface boxing (SA6002).
var respBufPool = sync.Pool{
	New: func() any { b := make([]byte, dnscryptcrypto.MaxDNSUDPPacketSize); return &b },
}

// errReadResponse wraps pooled-exchange read failures (the hot per-query
// failure path); the wrapped error stays errors.As-visible (dnscrypt tests
// match net-error timeouts through it).
var errReadResponse = errors.New("response read failed")

// New creates a Client for DNSCrypt DNS queries.
func New(getProxy func(*config.UpstreamServer) proxy.Dialer) *Client {
	return &Client{
		cache:      lrumap.New[string, *State](config.DefaultTransportMax * 2),
		getProxy:   getProxy,
		stateGroup: pending.NewResultGroup[string, *State](),
		udpPool:    connpool.NewUDPPool(config.DefaultMaxConns, config.DefaultMaxPipe, config.DefaultMaxPoolTotalConns, dnscryptExtractKey),
	}
}

// dnscryptExtractKey derives a response's pool match key.  DNSCrypt
// responses (UDP and TCP alike) carry the client-nonce prefix at [8:20]
// after the resolver magic; cert-fetch responses are plain DNS with the
// echoed message ID at [0:2].  The magic check is unambiguous: byte 2 of
// ResolverMagic (0x66) has the QR flag clear, so a valid DNS response
// header can never match it.
func dnscryptExtractKey(payload []byte) (connpool.MatchKey, bool) {
	if len(payload) >= dnscryptcrypto.ResolverMagicSize+dnscryptcrypto.NonceSize/2 &&
		bytes.Equal(payload[:dnscryptcrypto.ResolverMagicSize], dnscryptcrypto.ResolverMagic[:]) {
		return connpool.BytesKey(payload[dnscryptcrypto.ResolverMagicSize : dnscryptcrypto.ResolverMagicSize+dnscryptcrypto.NonceSize/2]), true
	}
	return connpool.PlainKey(payload)
}

// Execute sends an encrypted DNS query to a DNSCrypt resolver.
func (c *Client) Execute(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer, useTCP bool) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	stampAddr, providerName, publicKey, err := c.resolveStamp(server)
	if err != nil {
		return nil, fmt.Errorf("resolving dnscrypt stamp: %w", err)
	}

	route, err := anonymizedRoute(ctx, server, stampAddr)
	if err != nil {
		return nil, fmt.Errorf("anonymized relay: %w", err)
	}
	debugfRelay(route, server)

	state, err := c.state(ctx, stampAddr, providerName, publicKey, server, useTCP, route)
	if err != nil {
		return nil, fmt.Errorf("dnscrypt resolver state: %w", err)
	}

	resp, retryTCP, err := c.executeOnce(ctx, msg, state, stampAddr, providerName, server, useTCP, route, false)
	if err != nil {
		return nil, err
	}
	if !retryTCP {
		return resp, nil
	}
	// §5.4.2 item 1 (MUST): on TC, send the query again using TCP.  The
	// escalated UDP padding target was already recorded (item 2).
	if route == nil {
		// Direct: TCP carries §5.4.3 random padding and no UDP size cap, so
		// one retry resolves any truncation the UDP budget could not.
		// Depth-1 recursion: the TCP attempt below never sets retryTCP.
		return c.Execute(ctx, msg, server, true)
	}
	// Relayed (§11.8): the relay forwards the inner query upstream over UDP
	// regardless of the client→relay transport, so the TCP retry must still
	// carry the (escalated) inner UDP padding — only the leg changes.  Each
	// TC'd round escalates the budget first, converging in O(log n).
	for range maxTCRetries {
		resp, retry, err := c.executeOnce(ctx, msg, state, stampAddr, providerName, server, false, route, true)
		if err != nil {
			return nil, err
		}
		if !retry {
			return resp, nil
		}
	}
	return nil, errors.New("relayed query still truncated after TC escalation")
}

// executeOnce performs a single DNSCrypt query attempt.
// Returns (response, retryOverTCP, error).
// retryOverTCP is true when the response was truncated — the caller MUST
// retry the same query over TCP (draft-denis-dprive-dnscrypt §5.4.2 item 1).
// forceTCPWire moves the encrypted query to the TCP transport while keeping
// its UDP padding — the relayed TC retry and the oversized-relayed-query
// path both ride it (§11.6/§11.8).
func (c *Client) executeOnce(
	ctx context.Context,
	msg *dns.Msg,
	state *State,
	stampAddr, providerName string,
	server *config.UpstreamServer,
	useTCP bool,
	route *anonRoute,
	forceTCPWire bool,
) (*dns.Msg, bool, error) {
	// Pooled pack buffer — prepareQuery consumes msg.Data synchronously
	// (encrypting into a fresh output), so the buffer is released right
	// after the encryption (see plain/udp.go executeUDPPooled).
	packBuf := pool.AcquirePackBuf()
	msg.Data = packBuf
	packErr := msg.Pack()
	msgData := msg.Data
	if packErr != nil {
		pool.ReleasePackBuf(packBuf)
		msg.Data = nil
		return nil, false, fmt.Errorf("packing dns query: %w", packErr)
	}
	if cap(msgData) != pool.UDPBufferSize {
		pool.ReleasePackBuf(packBuf) // Pack grew past the class — recycle it, drop the grown buffer
	}
	msg.Data = nil

	q := &dnscryptcrypto.EncryptedQuery{
		ESVersion:   state.esVersion,
		ClientMagic: state.clientMagic,
		ClientPk:    state.publicKey,
		IsTCP:       useTCP,
	}
	if state.esVersion.IsPQ() {
		q.PQCertContext = state.pqCertContext
	}
	state.mu.Lock()
	q.MinQueryLen = route.budgetPadding(int(state.minQueryLen.Load()))
	// prepareQuery encrypts the bare DNS message — strip Msg.Data's 2-byte
	// length prefix before handing the wire to the crypto layer.
	encrypted, clientNonce, sharedKey, err := prepareQuery(state, q, msgData[dns.MsgPrefixSize:])
	state.mu.Unlock()
	pool.ReleasePackBuf(msgData) // class-capacity check inside; grown buffers are dropped
	if err != nil {
		return nil, false, fmt.Errorf("encrypting dnscrypt query: %w", err)
	}

	// tcpWire selects the transport the encrypted query rides on.  It
	// defaults to useTCP, but two relayed cases move a UDP-padded query onto
	// the TCP leg (the padding itself stays UDP-sized: the relay forwards
	// the inner query upstream over UDP, so the inner size budget must not
	// shrink — §11.8): the caller-forced TC retry, and a padded query whose
	// wire size exceeds the UDP payload-size target (§11.6 — the anonymized
	// prefix can push a PQ ciphertext query past 1232 bytes).
	tcpWire := useTCP || forceTCPWire
	if route != nil && !useTCP &&
		len(encrypted)+dnscryptcrypto.AnonymizedOverhead > pool.UDPBufferSize {
		tcpWire = true
		if log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt relayed query exceeds the UDP payload target, riding TCP to the relay | wire_len=%d", len(encrypted)+dnscryptcrypto.AnonymizedOverhead)
		}
	}

	proxyDialer := c.proxyDialer(server)
	network := "udp"
	if tcpWire {
		network = "tcp"
	}
	// Reuse pooled UDP connections — the per-query socket()/connect()/close()
	// syscall churn was the outbound hot path's dominant cost.  TCP is NOT
	// pooled: one connection per transaction (§5.4.4 prohibits multiple
	// transactions on the same TCP connection).  Proxied UDP sockets are
	// pooled too: the pool key includes the proxy, and the dialFunc
	// establishes the SOCKS5 ASSOCIATE relay — the handshake is paid once
	// per socket instead of per query.  A saturated/shut-down pool must fail
	// the query — its caps exist precisely to bound concurrent dials, and a
	// per-query fallback would bypass them (same discipline as plain/udp.go);
	// only failures a fresh socket could still fix keep the per-query dial.
	dialAddr := state.serverAddress
	if route != nil {
		dialAddr = route.dialAddr
	}
	poolKey := dialAddr
	if proxyDialer != nil {
		poolKey += "|" + server.Proxy
	}
	var pooledUDP *connpool.UDPConn
	var conn net.Conn
	if !tcpWire && c.udpPool != nil {
		pooledUDP, err = c.udpPool.Acquire(ctx, poolKey, dialAddr, false, func(dialCtx context.Context, addr string) (net.Conn, error) {
			if proxyDialer != nil {
				return proxyDialer.DialUDP(dialCtx, addr)
			}
			var d net.Dialer
			return hostresolve.Default.DialContext(dialCtx, "udp", addr, &d)
		})
		if err != nil {
			if ctx.Err() != nil ||
				errors.Is(err, connpool.ErrNoAvailableSocket) ||
				errors.Is(err, connpool.ErrMaxConnsReached) ||
				errors.Is(err, connpool.ErrPoolShutdown) {
				return nil, false, err
			}
			// Dial failed — fall back to a per-query dial rather than
			// failing the query.
			if log.IsDebug() {
				log.Debugf("UPSTREAM: DNSCrypt UDP pool acquire failed for %s: %v", state.serverAddress, err)
			}
		}
	}
	if pooledUDP == nil {
		if proxyDialer != nil {
			if tcpWire {
				conn, err = proxyDialer.DialContext(ctx, "tcp", dialAddr)
			} else {
				conn, err = proxyDialer.DialUDP(ctx, dialAddr)
			}
		} else {
			conn, err = hostresolve.Default.DialContext(ctx, network, dialAddr, &net.Dialer{})
		}
		if err != nil {
			return nil, false, fmt.Errorf("dialing dnscrypt server %s: %w", state.serverAddress, err)
		}
		defer func() { _ = conn.Close() }()
	}

	// Pooled sockets need no per-query deadline — UDPConn.Exchange bounds the
	// wait by ctx itself.
	if conn != nil {
		deadline, ok := ctx.Deadline()
		if ok {
			_ = conn.SetDeadline(deadline)
		}
	}

	var respPayload []byte
	// pooledWire holds the undecoded pool buffer (fork-style: 2-byte length
	// prefix + datagram) for ReleaseUDPPayload, whose capacity-class routing
	// needs the original slice.  pooledPayload marks it as pool-owned — only
	// those buffers go back via ReleaseUDPPayload; the per-query fallbacks
	// below use private buffers (respBufPool or fresh allocations) that
	// would corrupt the shared pool if released into it.
	var pooledWire []byte
	pooledPayload := false
	switch {
	case pooledUDP != nil:
		// Pooled UDP socket: route by the client-nonce prefix echoed in the
		// response header.  Decrypt below re-checks the nonce half and the
		// message ID — a misrouted datagram can never be served.  The pool
		// speaks fork-style Msg.Data (strips the 2-byte prefix on write,
		// prepends it on read) — the encrypted frame rides inside that
		// envelope.
		pooledPayload = true
		wire, _, exErr := pooledUDP.Exchange(ctx, zdnsutil.WithWirePrefix(route.anonymized(encrypted)), connpool.BytesKey(clientNonce[:dnscryptcrypto.NonceSize/2])) // _ = ttl: datagram identity is the nonce, hopguard does not key DNSCrypt conns
		if exErr != nil {
			if pooledUDP.IsDead() {
				c.udpPool.Remove(pooledUDP)
			}
			// Same as TCP: a read error is not a certificate problem.
			return nil, false, errors.Join(errReadResponse, exErr)
		}
		pooledWire = wire
		respPayload = wire[dns.MsgPrefixSize:]
	case tcpWire:
		if writeErr := dnscryptcrypto.WritePrefixed(route.anonymized(encrypted), conn); writeErr != nil {
			return nil, false, fmt.Errorf("writing dnscrypt TCP query: %w", writeErr)
		}
		respPayload, err = readPrefixedWithCancel(ctx, conn)
		if err != nil {
			// NOT a certificate problem: a read error (timeout from a
			// saturated server, network drop) leaves the cached state valid —
			// invalidating it here would make every retry re-fetch the cert.
			return nil, false, fmt.Errorf("reading dnscrypt TCP response: %w", err)
		}
	default:
		_, err = conn.Write(route.anonymized(encrypted))
		if err != nil {
			return nil, false, fmt.Errorf("writing dnscrypt query: %w", err)
		}
		// Decrypt copies the payload out (XchachaOpen allocates fresh), so
		// the pooled buffer is safe to return via defer once Decrypt ran.
		respBufPtr, ok := respBufPool.Get().(*[]byte)
		if !ok {
			b := make([]byte, dnscryptcrypto.MaxDNSUDPPacketSize)
			respBufPtr = &b
		}
		respBuf := *respBufPtr
		defer respBufPool.Put(respBufPtr)
		n, udpErr := readUDPWithCancel(ctx, conn, respBuf)
		if udpErr != nil {
			// Same as TCP: a read error is not a certificate problem.
			return nil, false, fmt.Errorf("reading dnscrypt response: %w", udpErr)
		}
		respPayload = respBuf[:n]
	}

	resp := &dnscryptcrypto.EncryptedResponse{
		ESVersion: state.esVersion,
	}
	// Decrypt copies the payload out — the pooled response buffer can be
	// returned now, regardless of decrypt success.  Capture the wire
	// size first: the estimator below runs after the buffer is released.
	respLen := len(respPayload)
	decrypted, err := resp.Decrypt(respPayload, sharedKey, clientNonce)
	if pooledPayload {
		connpool.ReleaseUDPPayload(pooledWire)
	}
	if err != nil {
		c.deleteState(stampAddr, providerName)
		return nil, false, fmt.Errorf("decrypting dnscrypt response: %w", err)
	}

	if len(resp.PQControl) > 0 {
		ticket, lifetime, parseErr := dnscryptcrypto.PQParseControlBlock(resp.PQControl)
		if parseErr == nil && len(ticket) > 0 &&
			dnscryptcrypto.PQResumedOverhead(len(ticket))+dnscryptcrypto.PQMinPaddingResumed <= dnscryptcrypto.MaxDNSUDPPacketSize {
			state.mu.Lock()
			// Derive the resume secret from THIS query's key: state.sharedKey
			// is a shared mutable field a concurrent in-flight PQ query can
			// overwrite between encryption and this read, producing a
			// resume secret the server cannot open.
			pqResumeSecret, err := dnscryptcrypto.PQResumeSecret(sharedKey, state.clientMagic, clientNonce[:dnscryptcrypto.NonceSize/2])
			if err != nil {
				state.mu.Unlock()
				if log.IsDebug() {
					log.Debugf("UPSTREAM: DNSCrypt PQ resume secret derivation failed: %v", err)
				}
			} else {
				state.pqResumeSecret = pqResumeSecret
				state.pqTicket = ticket
				// RFC §11.7.1: cap ticket expiry by certificate expiry.
				ticketExpiry := time.Now().Add(time.Duration(lifetime) * time.Second)
				if state.expires.Before(ticketExpiry) {
					ticketExpiry = state.expires
				}
				state.pqTicketExpiry = ticketExpiry
				state.mu.Unlock()
				if log.IsDebug() {
					log.Debugf("UPSTREAM: DNSCrypt PQ resumption ticket stored (expires in %ds)", lifetime)
				}
			}
		} else if len(ticket) > 0 {
			if log.IsDebug() {
				log.Debugf("UPSTREAM: DNSCrypt discarded oversized PQ resumption ticket (%d bytes)", len(ticket))
			}
		}
	}

	if log.IsDebug() {
		log.Debugf("UPSTREAM: DNSCrypt decrypted response from %s (%d bytes)", state.serverAddress, len(decrypted))
	}
	response := pool.DefaultMessage.Get()
	// The crypto layer yields bare wire — wrap it into fork-style Msg.Data
	// for Unpack.
	response.Data = zdnsutil.WithWirePrefix(decrypted)
	err = response.Unpack()
	if err != nil {
		pool.DefaultMessage.Put(response)
		c.deleteState(stampAddr, providerName)
		return nil, false, fmt.Errorf("unpacking dnscrypt response: %w", err)
	}
	response.Data = nil
	// Reject ID mismatches like the other transports —
	// a misbehaving upstream returning a stale datagram must not be served.
	if response.ID != msg.ID {
		pool.DefaultMessage.Put(response)
		c.deleteState(stampAddr, providerName)
		return nil, false, fmt.Errorf("response id mismatch: expected %d, got %d", msg.ID, response.ID)
	}

	if response.Truncated {
		// §5.4.2 item 2: record the larger UDP padding target for future UDP
		// queries — blindAdjust at least doubles the budget (+64 floor is
		// the RFC minimum) and resets the EWMA so a concurrent shrink cannot
		// undo the escalation.  This is bookkeeping only; the truncated query
		// itself goes straight to TCP.
		if state.blindAdjust() && log.IsDebug() {
			log.Debugf("UPSTREAM: DNSCrypt min-query-len escalated to %d after TC", state.minQueryLen.Load())
		}
		if useTCP {
			// The caller already chose TCP and the response is still
			// truncated: deliver an error, not a truncated payload — the
			// caller would otherwise parse and cache incomplete data
			// without any TC awareness.
			pool.DefaultMessage.Put(response)
			return nil, false, errors.New("response still truncated over TCP")
		}
		// §5.4.2 item 1 (MUST): send the query again using TCP — no
		// intermediate UDP escalation rounds.  The caller picks the retry
		// shape: direct → random §5.4.3 TCP padding; relayed → escalated
		// inner UDP padding on the TCP leg (§11.8).
		pool.DefaultMessage.Put(response)
		return nil, true, nil
	}

	// Feed the observed response size into the estimator: when responses
	// stay well below the padded query budget, minQueryLen shrinks over
	// time (draft §5.4.2 — the adjustment algorithm is implementation-defined).
	state.adjustQuerySize(respLen)
	return response, false, nil
}

// readUDPWithCancel reads a datagram into buf, returning early when ctx is
// cancelled.  Without this, conn.Read blocks until the deadline even after
// the resolver fan-out cancels this query (first-wins), stranding a goroutine
// + socket per query until the full timeout.  On cancellation the conn is
// closed to unblock the reader, and the caller waits for it to exit before
// the pooled buffer may be reused.
func readUDPWithCancel(ctx context.Context, conn net.Conn, buf []byte) (int, error) {
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		defer zdnsutil.HandlePanic("DNSCrypt read")
		n, err := conn.Read(buf)
		ch <- result{n, err}
	}()
	select {
	case r := <-ch:
		return r.n, r.err
	case <-ctx.Done():
		_ = conn.Close()
		<-ch // reader is unblocked by the close; wait so buf is not reused early
		return 0, ctx.Err()
	}
}

// readPrefixedWithCancel reads a length-prefixed DNSCrypt TCP frame, returning
// early on ctx cancellation — same rationale and discipline as readUDPWithCancel.
func readPrefixedWithCancel(ctx context.Context, conn net.Conn) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		defer zdnsutil.HandlePanic("DNSCrypt read")
		data, err := dnscryptcrypto.ReadPrefixed(conn)
		ch <- result{data, err}
	}()
	select {
	case r := <-ch:
		return r.data, r.err
	case <-ctx.Done():
		_ = conn.Close()
		<-ch
		return nil, ctx.Err()
	}
}

// WarmUp pre-fetches the DNSCrypt certificate for the given server.
func (c *Client) WarmUp(ctx context.Context, server *config.UpstreamServer) {
	addr, providerName, publicKey, err := c.resolveStamp(server)
	if err != nil {
		log.Debugf("UPSTREAM: DNSCrypt WarmUp failed for %s: %v", server.Address, err)
		return
	}
	route, err := anonymizedRoute(ctx, server, addr)
	if err != nil {
		log.Debugf("UPSTREAM: DNSCrypt WarmUp failed for %s: %v", server.Address, err)
		return
	}
	debugfRelay(route, server)
	// _ = error: WarmUp is best-effort — a cert-fetch failure here is only a
	// missed pre-warm; the first real query will fetch the state itself.
	_, _ = c.state(ctx, addr, providerName, publicKey, server, server.Protocol == config.ProtoDNSCryptTCP, route)
}

// proxyDialer returns a cached SOCKS5Dialer for the server's proxy URL,
// or nil when no proxy is configured or no proxy function is available.
func (c *Client) proxyDialer(server *config.UpstreamServer) proxy.Dialer {
	if c.getProxy == nil {
		return nil
	}
	return c.getProxy(server)
}

// Close clears the cached DNSCrypt state and shuts down the UDP socket pool.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.cacheMu.Lock()
	c.cache = nil
	c.cacheMu.Unlock()
	if c.udpPool != nil {
		c.udpPool.Shutdown()
	}
}

// ReapDead drops dead sockets from the DNSCrypt UDP pool.  Called
// periodically by the server.
func (c *Client) ReapDead() {
	if c == nil {
		return
	}
	if c.udpPool != nil {
		c.udpPool.ReapDead()
	}
}

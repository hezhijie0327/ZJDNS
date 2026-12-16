package plain

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
	"zjdns/config"
	"zjdns/internal/hostresolve"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/defense"
	proxy "zjdns/server/proxy"
	socks5 "zjdns/server/proxy/socks5"
	"zjdns/server/transport"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
)

// errQuestionMismatch rejects a pooled single-read response whose question
// section does not echo the query — a stale or forged datagram must not be
// served on its ID alone.
var errQuestionMismatch = errors.New("pooled UDP response question mismatch")

// matchQuestion is the transport-wide question-echo check (the collect
// machine in the middleware uses the same exported form).
func matchQuestion(response, query *dns.Msg) bool {
	return transport.MatchQuestion(response, query)
}

// ExecuteUDP sends a DNS query over pooled single-read UDP to the upstream
// server, optionally routing through a SOCKS5 proxy — the collect defense
// (spoofguard multi-read + hopguard TTL gate) is the CollectGuard
// middleware around this line; a query reaching here takes the plain
// single-read discipline.
func (c *Client) ExecuteUDP(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	if msg == nil {
		return nil, errors.New("nil query message")
	}
	if server == nil {
		return nil, errors.New("nil server config")
	}
	proxyDialer := c.getProxy(server)

	// Pooled path: reuse connected UDP sockets, proxied ASSOCIATE relays
	// included (see pool/udp.go).
	if c.udpPool != nil {
		resp, err := c.executeUDPPooled(ctx, msg, server)
		if err == nil {
			return resp, nil
		}
		// A canceled/expired context can never succeed past this point,
		// and the pool's saturation errors exist precisely to bound
		// concurrent dials — falling through to a per-query dial either
		// re-dials on a dead context or bypasses the caps.  Fall through
		// to a per-query dial only for pool failures a fresh socket could
		// still fix (write errors, closed connections).
		if ctx.Err() != nil ||
			errors.Is(err, connpool.ErrNoAvailableSocket) ||
			errors.Is(err, connpool.ErrMaxConnsReached) ||
			errors.Is(err, connpool.ErrPoolShutdown) {
			return nil, err
		}
	}

	// Pool unavailable or failed — per-query dials.
	if proxyDialer != nil {
		resp, err := c.exchangeViaProxyUDP(ctx, msg, server.Address, proxyDialer)
		return resp, err
	}

	resp, err := c.exchangeOneShotUDP(ctx, msg, server.Address)
	return resp, err
}

// exchangeOneShotUDP is the per-query-dial fallback for pool failures a fresh
// socket could still fix.  It dials, sends once, and reads until a datagram
// carrying the query ID and echoing the question arrives or the deadline
// expires — the same contract the pooled path gives a query, minus the socket
// reuse.
func (c *Client) exchangeOneShotUDP(ctx context.Context, msg *dns.Msg, addr string) (*dns.Msg, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}
	var d net.Dialer
	d.Control = recvErrControl
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial udp: %w", err)
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// UDP datagrams carry the message only — Msg.Data's 2-byte TCP-style
	// length prefix (MsgPrefixSize) is stripped on write.
	if _, err := conn.Write(msg.Data[dns.MsgPrefixSize:]); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	// Protocol-max read bound: the pooled path caps at 16 KiB, but this cold
	// path would rather over-allocate once than truncate mid-record (a
	// half-record breaks Unpack where a TC-flagged response would not).
	// Datagrams are read at MsgPrefixSize so the delivered Msg.Data is
	// fork-style: length prefix + datagram.
	buf := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize)
	for {
		n, err := conn.Read(buf[dns.MsgPrefixSize:])
		if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}
		// ID match guards against stale replies from a previous query on a
		// recycled NAT mapping; anything else is read and discarded.
		if n < 12 ||
			buf[dns.MsgPrefixSize] != msg.Data[dns.MsgPrefixSize] ||
			buf[dns.MsgPrefixSize+1] != msg.Data[dns.MsgPrefixSize+1] {
			continue
		}
		response := pool.DefaultMessage.Get()
		response.Data = buf[:dns.MsgPrefixSize+n]
		binary.BigEndian.PutUint16(response.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		if err := response.Unpack(); err != nil {
			pool.DefaultMessage.Put(response)
			return nil, fmt.Errorf("unpack: %w", err)
		}
		response.Data = nil
		// Question verification (RFC 7766 §7 discipline) — a stale/duplicated
		// datagram can carry this query's ID for a different question.
		if !transport.MatchQuestion(response, msg) {
			pool.DefaultMessage.Put(response)
			continue
		}
		return response, nil
	}
}

// acquireUDP gets a pooled UDP socket for the server, dialing through the
// SOCKS5 proxy when configured.  The pool key includes the proxy so direct
// and proxied sockets never share a relay, and the ASSOCIATE handshake is
// paid once per socket instead of per query.  wantTTL requests IP TTL
// capture on freshly dialed sockets — it is part of the KEY as well: TTL
// capture is a per-socket dial-time property, so a TTL-less socket pooled
// under the same key would silently disable hopguard for every later
// hopguard-enabled query that reuses it.
func (c *Client) acquireUDP(ctx context.Context, addr, proxyURL string, wantTTL bool, proxyDialer proxy.Dialer) (*connpool.UDPConn, error) {
	key := addr
	if proxyURL != "" {
		key = addr + "|" + proxyURL
	}
	if wantTTL {
		key += "|ttl"
	}
	return c.udpPool.Acquire(ctx, key, addr, wantTTL, func(dialCtx context.Context, a string) (net.Conn, error) {
		if proxyDialer != nil {
			return proxyDialer.DialUDP(dialCtx, a)
		}
		var d net.Dialer
		d.Control = recvErrControl
		return hostresolve.Default.DialContext(dialCtx, "udp", a, &d)
	})
}

// executeUDPPooled serves a query over a pooled single-read socket.  The
// query ID is rewritten to a per-socket tracking ID (demultiplexing key);
// the response is verified against the original question before being
// returned — a misrouted datagram (ID collision after wrap-around, or a
// buggy server echoing a stale reply) can never be served as this query's
// response.
func (c *Client) executeUDPPooled(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) (*dns.Msg, error) {
	uc, err := c.acquireUDP(ctx, server.Address, server.Proxy, server.HasDefense(config.DefenseHopguard), c.getProxy(server))
	if err != nil {
		return nil, err
	}

	originalID := msg.ID
	trackingID := uc.NextID()
	msg.ID = trackingID
	// Pack into a pooled buffer — msg.Pack reuses msg.Data's capacity, and
	// Message.Put zeroes Data, so this avoids the per-query pack allocation.
	// The buffer is released only after Exchange has consumed msgData (a
	// concurrent PackQuery would otherwise overwrite the wire in flight).
	packBuf := pool.AcquirePackBuf()
	msg.Data = packBuf
	packErr := msg.Pack()
	msgData := msg.Data
	if packErr != nil {
		pool.ReleasePackBuf(packBuf)
		msg.Data = nil
		msg.ID = originalID
		return nil, packErr
	}
	if cap(msgData) != pool.UDPBufferSize {
		pool.ReleasePackBuf(packBuf) // Pack grew past the class — recycle it, drop the grown buffer
	}
	msg.Data = nil
	msg.ID = originalID

	payload, respTTL, err := uc.Exchange(ctx, msgData, connpool.IDKey(trackingID))
	pool.ReleasePackBuf(msgData) // class-capacity check inside; grown buffers are dropped
	if err != nil {
		if uc.IsDead() {
			c.udpPool.Remove(uc)
		}
		return nil, err
	}

	response := pool.DefaultMessage.Get()
	response.Data = payload
	if err := response.Unpack(); err != nil {
		// Return the pooled payload buffer.
		connpool.ReleaseUDPPayload(payload)
		pool.DefaultMessage.Put(response)
		return nil, err
	}
	response.Data = nil
	// Payload consumed (unpacked, no longer referenced) — return it.
	connpool.ReleaseUDPPayload(payload)
	response.ID = originalID

	// Question verification (RFC 7766 §7 discipline): the routing key was the
	// ID, but a stale/duplicated datagram could carry a matching ID for a
	// different question.
	if !transport.MatchQuestion(response, msg) {
		pool.DefaultMessage.Put(response)
		return nil, errQuestionMismatch
	}
	// Per-datagram hopguard verification for every qtype: the socket's TTL
	// capture gates this exact datagram against the armed fingerprint.  TTL
	// 0 (capture unavailable) is never a positive verification.
	// Non-A/AAAA queries (DNSKEY, NS, DS, HTTPS, TXT, …) are not injection
	// targets, so a Validate-passing TTL also teaches the baseline once it
	// is armed — but NOT during learning: this single-read path trusts its
	// first ID-matching datagram with no collect discipline, so under
	// injection that datagram is the forger's (the DNSKEY sub-query
	// poisoning vector).  Armed traffic is Validate-gated and safe to
	// calibrate with.
	var hg *defense.HopGuard
	if server.HasDefense(config.DefenseHopguard) {
		hg = c.hopGuard
	}
	isAQtype := len(msg.Question) > 0 &&
		(dns.RRToType(msg.Question[0]) == dns.TypeA || dns.RRToType(msg.Question[0]) == dns.TypeAAAA)
	if hg != nil && respTTL != 0 && hg.Validate(server.Address, respTTL) && !isAQtype && hg.Confident(server.Address) {
		// Armed-baseline calibration: a Validate-passing TTL on a non-A/AAAA
		// query teaches the armed baseline (not during learning — this
		// single-read path trusts its first ID-matching datagram with no
		// collect discipline, so under injection that datagram is the
		// forger's; the DNSKEY sub-query poisoning vector).
		hg.Feed(server.Address, respTTL)
	}
	return response, nil
}

// exchangeViaProxyUDP sends a DNS query over UDP through a SOCKS5 proxy
// using UDP ASSOCIATE (RFC 1928 §6).
func (c *Client) exchangeViaProxyUDP(ctx context.Context, msg *dns.Msg, addr string, proxyDialer proxy.Dialer) (*dns.Msg, error) {
	if err := msg.Pack(); err != nil {
		return nil, err
	}

	pconn, err := dialProxyUDP(ctx, proxyDialer, addr, msg.Data[dns.MsgPrefixSize:])
	if err != nil {
		return nil, err
	}
	defer func() { _ = pconn.Close() }()
	// The ASSOCIATE handshake consumed the dial deadline — restore
	// ctx-bound deadlines or a lost datagram hangs ReadFrom forever.
	stop := context.AfterFunc(ctx, func() { _ = pconn.SetDeadline(time.Now()) })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = pconn.SetDeadline(deadline)
	}

	respBuf, ok := socks5.ReadPool.Get().(*[]byte)
	if !ok {
		return nil, errors.New("socks5 read pool type error")
	}
	defer func() { clear(*respBuf); socks5.ReadPool.Put(respBuf) }()

	// Read until a datagram carrying the query ID and echoing the question
	// arrives — a stray datagram from the relay is read and discarded, never
	// served as this query's response (RFC 7766 §7 discipline).  Datagrams
	// are read at MsgPrefixSize so the delivered Msg.Data is fork-style.
	for {
		n, _, readErr := pconn.ReadFrom((*respBuf)[dns.MsgPrefixSize:])
		if readErr != nil {
			// A malformed relay datagram is consumed and discarded like
			// every other stray — one malformed datagram ahead of the real
			// answer must not abort the exchange.
			if errors.Is(readErr, socks5.ErrSOCKS5Datagram) {
				continue
			}
			return nil, readErr
		}

		response := pool.DefaultMessage.Get()
		response.Data = (*respBuf)[:dns.MsgPrefixSize+n]
		binary.BigEndian.PutUint16(response.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
		if err := response.Unpack(); err != nil {
			pool.DefaultMessage.Put(response)
			return nil, err
		}
		response.Data = nil
		// ID match guards against stale replies for a different query; a
		// matching ID with a different question is equally foreign.
		if response.ID != msg.ID || !matchQuestion(response, msg) {
			pool.DefaultMessage.Put(response)
			continue
		}
		return response, nil
	}
}

// dialProxyUDP creates a SOCKS5 UDP ASSOCIATE connection and sends the packed
// query to the remote address.
func dialProxyUDP(ctx context.Context, proxyDialer proxy.Dialer, addr string, packed []byte) (net.PacketConn, error) {
	pconn, err := proxyDialer.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}

	remoteAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		_ = pconn.Close()
		return nil, err
	}

	if _, err := pconn.WriteTo(packed, remoteAddr); err != nil {
		_ = pconn.Close()
		return nil, err
	}

	return pconn, nil
}

// AcquireCollect implements transport.DatagramCollect: the pooled-socket
// checkout the collect middleware drives (the pool key carries proxy +
// TTL-capture want — a TTL-less socket pooled under the same key would
// silently disable hopguard for every later hopguard-enabled query).
func (c *Client) AcquireCollect(ctx context.Context, server *config.UpstreamServer) (transport.CollectSocket, error) {
	if c.udpPool == nil {
		return nil, errors.New("udp pool unavailable")
	}
	uc, err := c.acquireUDP(ctx, server.Address, server.Proxy, server.HasDefense(config.DefenseHopguard), c.getProxy(server))
	if err != nil {
		return nil, err
	}
	return uc, nil
}

// EvictDead implements transport.DatagramCollect: the machine observed
// the socket dead mid-exchange.
func (c *Client) EvictDead(cs transport.CollectSocket) {
	if uc, ok := cs.(*connpool.UDPConn); ok {
		c.udpPool.Remove(uc)
	}
}

// WarnCaptureUnavailable implements transport.DatagramCollect: notice the
// TTL-capture degradation once per address.
func (c *Client) WarnCaptureUnavailable(addr string) {
	if _, warned := c.hopguardWarned.LoadOrStore(addr, struct{}{}); !warned {
		log.Debugf("UPSTREAM: hopguard TTL/HopLimit capture not available on %s", addr)
	}
}

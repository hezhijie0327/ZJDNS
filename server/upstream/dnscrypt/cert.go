package dnscrypt

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/resolv"
	zpool "zjdns/server/upstream/pool"

	"codeberg.org/miekg/dns"
)

// certFetchTimeout is the hard budget for a single certificate fetch
// (UDP or TCP attempt).  ResultGroup promotion runs the fetch with
// context.WithoutCancel(ctx) — no cancellation, no deadline — so relying
// on ctx.Deadline() alone leaves conn.Read unbounded and leaks a goroutine
// per promoted follower when the upstream never answers (blackholed UDP).
// Every socket read therefore applies its own deadline: the earlier of this
// budget and the caller's deadline when one exists.  Package-level var, not
// const: the package's own timeout tests override it — no production code
// may write it.
var certFetchTimeout = config.DefaultDNSQueryTimeout

// fetchCert sends a plain DNS query to addr and returns the unpacked response.
// When preferTCP is true, the query goes directly over TCP (pooled when
// available) — matching dnscrypt-proxy's force_tcp behaviour.  Otherwise UDP
// is tried first; falls back to TCP on error (firewall blocking UDP, NAT
// dropping fragments) or truncation per §10.3 of draft-denis-dprive-dnscrypt-10.
func (c *Client) fetchCert(ctx context.Context, addr string, query []byte, preferTCP bool, server *config.UpstreamServer, route *anonRoute) (*dns.Msg, error) {
	if preferTCP {
		return c.fetchCertTCP(ctx, addr, query, server, route)
	}

	resp, err := c.fetchCertUDP(ctx, addr, query, server, route)

	// Fast path: UDP succeeded without truncation.
	if err == nil && !resp.Truncated {
		return resp, nil
	}

	// UDP failed or truncated — fall back to TCP.
	if err != nil {
		log.Debugf("UPSTREAM: DNSCrypt cert UDP failed: %v, falling back to TCP", err)
	} else {
		log.Debugf("UPSTREAM: DNSCrypt cert response truncated, retrying over TCP")
	}

	tcpResp, tcpErr := c.fetchCertTCP(ctx, addr, query, server, route)
	if tcpErr != nil {
		if err != nil {
			return nil, fmt.Errorf("udp: %w; tcp: %w", err, tcpErr)
		}
		// TCP failed but the truncated UDP response is better than nothing.
		log.Debugf("UPSTREAM: DNSCrypt cert TCP retry failed: %v", tcpErr)
		return resp, nil
	}
	return tcpResp, nil
}

// fetchCertUDP fetches the certificate over UDP: pooled when available (the
// socket routes the plain-DNS response by the echoed message ID — the shared
// extractor handles both DNSCrypt and plain responses), raw per-fetch dial
// otherwise.
func (c *Client) fetchCertUDP(ctx context.Context, addr string, query []byte, server *config.UpstreamServer, route *anonRoute) (*dns.Msg, error) {
	if c.udpPool != nil && len(query) >= 2 {
		proxyDialer := c.proxyDialer(server)
		dialAddr := addr
		if route != nil {
			dialAddr = route.dialAddr
		}
		key := dialAddr
		if proxyDialer != nil {
			key += "|" + server.Proxy
		}
		uc, err := c.udpPool.Acquire(ctx, key, dialAddr, false, func(dialCtx context.Context, a string) (net.Conn, error) {
			if proxyDialer != nil {
				return proxyDialer.DialUDP(dialCtx, a)
			}
			var d net.Dialer
			return resolv.Default.DialContext(dialCtx, "udp", a, &d)
		})
		if err == nil {
			// The UDP pool exchanges fork-style Msg.Data — the anonymized
			// datagram (relay prefix + the bare query) rides in the same
			// envelope; the match key reads the ID behind relay prefix and
			// fork prefix.  (_ = ttl: certificate fetch carries no defense
			// gating)
			bare := query[dns.MsgPrefixSize:]
			key := query[dns.MsgPrefixSize : dns.MsgPrefixSize+2]
			if route != nil {
				bare = route.anonymized(bare)
				key = bare[len(route.prefix) : len(route.prefix)+2]
			}
			respPayload, _, err := uc.Exchange(ctx, zdnsutil.WithWirePrefix(bare), zpool.BytesKey(key))
			if err == nil {
				resp := &dns.Msg{}
				resp.Data = respPayload // fork-style — readLoop assembles prefix + datagram
				unpackErr := resp.Unpack()
				resp.Data = nil
				// Return the tiered-pool payload buffer — the response
				// records were copied out by the copy-based Unpack.
				zpool.ReleaseUDPPayload(respPayload)
				if unpackErr == nil {
					return resp, nil
				}
				log.Debugf("UPSTREAM: DNSCrypt cert pooled UDP unpack failed: %v", unpackErr)
			} else {
				if uc.IsDead() {
					c.udpPool.Remove(uc)
				}
				log.Debugf("UPSTREAM: DNSCrypt cert pooled UDP failed: %v, falling back to raw dial", err)
			}
		}
	}
	rawAddr, rawQuery := addr, query[dns.MsgPrefixSize:]
	if route != nil {
		rawAddr, rawQuery = route.dialAddr, route.anonymized(rawQuery)
	}
	if proxyDialer := c.proxyDialer(server); proxyDialer != nil {
		conn, dErr := proxyDialer.DialUDP(ctx, rawAddr)
		if dErr != nil {
			return nil, fmt.Errorf("dial udp via proxy: %w", dErr)
		}
		return certExchangeUDP(ctx, conn, rawQuery)
	}
	return fetchCertOverUDP(ctx, rawAddr, rawQuery)
}

// fetchCertTCP fetches the certificate over TCP: pooled when available (the
// raw pool frames the query and routes the response by its message ID),
// raw per-fetch dial otherwise.  Cert fetches are rare (once per certificate
// lifetime per server) — the pool is a connection-reuse bonus on top of the
// singleflight dedup in state(), not a critical path.
func (c *Client) fetchCertTCP(ctx context.Context, addr string, query []byte, server *config.UpstreamServer, route *anonRoute) (*dns.Msg, error) {
	if c.tcpPool != nil && len(query) >= 2 {
		proxyDialer := c.proxyDialer(server)
		dialAddr := addr
		if route != nil {
			dialAddr = route.dialAddr
		}
		key := dialAddr
		if proxyDialer != nil {
			key += "|" + server.Proxy
		}
		rc, err := c.tcpPool.Acquire(ctx, key, dialAddr, func(dialCtx context.Context, a string) (net.Conn, error) {
			if proxyDialer != nil {
				return proxyDialer.DialContext(dialCtx, "tcp", a)
			}
			var d net.Dialer
			return resolv.Default.DialContext(dialCtx, "tcp", a, &d)
		})
		if err == nil {
			// RawConn exchanges bare frames — strip Msg.Data's prefix; the
			// match key reads the ID behind the relay prefix when routed.
			bare := query[dns.MsgPrefixSize:]
			key := query[dns.MsgPrefixSize : dns.MsgPrefixSize+2]
			if route != nil {
				bare = route.anonymized(bare)
				key = bare[len(route.prefix) : len(route.prefix)+2]
			}
			respPayload, err := rc.Exchange(ctx, bare, zpool.BytesKey(key))
			if err == nil {
				resp, unpackErr := unpackCertResponse(respPayload)
				// Return the tiered-pool payload buffer — Unpack copied
				// the records out and cleared the alias.
				zpool.ReleaseUDPPayload(respPayload)
				if unpackErr == nil {
					return resp, nil
				}
				log.Debugf("UPSTREAM: DNSCrypt cert pooled TCP unpack failed: %v", unpackErr)
			} else {
				if rc.IsDead() {
					c.tcpPool.Remove(rc)
				}
				log.Debugf("UPSTREAM: DNSCrypt cert pooled TCP failed: %v, falling back to raw dial", err)
			}
		}
	}
	rawAddr, rawQuery := addr, query
	if route != nil {
		// The fork-style frame IS the TCP body — wrap the prefixed datagram
		// in a fresh length prefix (§10.2: the TCP length covers the whole
		// anonymized query).
		rawAddr, rawQuery = route.dialAddr, zdnsutil.WithWirePrefix(route.anonymized(query[dns.MsgPrefixSize:]))
	}
	if proxyDialer := c.proxyDialer(server); proxyDialer != nil {
		conn, dErr := proxyDialer.DialContext(ctx, "tcp", rawAddr)
		if dErr != nil {
			return nil, fmt.Errorf("dial tcp via proxy: %w", dErr)
		}
		return certExchangeTCP(ctx, conn, rawQuery)
	}
	return fetchCertOverTCP(ctx, rawAddr, rawQuery)
}

// padCertQuery grows the certificate query to paddedLen with a PADDING
// pseudo-record, the way dnscrypt-proxy's packDNSExchangeQuery does: a
// relayed cert fetch rides UDP at the relay's upstream hop, and the target
// caps its UDP cert response at the received query size — the full
// certificate only fits once the query is padded.
func padCertQuery(query *dns.Msg, paddedLen int) {
	pad := &dns.PADDING{}
	query.Pseudo = append(query.Pseudo, pad)
	query.UDPSize = dns.MaxMsgSize
	if err := query.Pack(); err != nil {
		return // unchanged query: the fetch falls back to TCP as usual
	}
	if padding := paddedLen - (len(query.Data) - dns.MsgPrefixSize); padding > 0 {
		pad.Padding = strings.Repeat("00", padding)
		_ = query.Pack()
	}
}

// unpackCertResponse unpacks a bare cert-fetch response body (RawConn strips
// the frame prefix).
func unpackCertResponse(payload []byte) (*dns.Msg, error) {
	resp := &dns.Msg{}
	resp.Data = zdnsutil.WithWirePrefix(payload)
	if err := resp.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	// The records were copied out by the copy-based Unpack — drop the alias so
	// the caller can release the pooled payload buffer safely.
	resp.Data = nil
	return resp, nil
}

// fetchCertOverUDP sends a single UDP DNS query and returns the unpacked response.
func fetchCertOverUDP(ctx context.Context, addr string, query []byte) (*dns.Msg, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial udp: %w", err)
	}
	return certExchangeUDP(ctx, conn, query)
}

// certExchangeUDP writes query on the connected socket and reads one reply —
// shared by the direct and the proxy-dialed certificate fetch.
func certExchangeUDP(ctx context.Context, conn net.Conn, query []byte) (*dns.Msg, error) {
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(certFetchTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// The caller hands over the exact datagram to write — the bare DNS
	// message, or the anonymized prefix + message.
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	buf := make([]byte, dns.MsgPrefixSize+config.DefaultDNSCryptResponseBuffer)
	n, err := conn.Read(buf[dns.MsgPrefixSize:])
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}

	resp := &dns.Msg{}
	resp.Data = buf[:dns.MsgPrefixSize+n]
	binary.BigEndian.PutUint16(resp.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
	if err := resp.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	return resp, nil
}

// fetchCertOverTCP sends a DNS query over TCP (2-byte length prefix) and
// returns the unpacked response.
func fetchCertOverTCP(ctx context.Context, addr string, query []byte) (*dns.Msg, error) {
	// DialContext, not net.Dial: the connect itself must honor the query
	// budget — a black-holed peer (dropped SYN) would otherwise block far
	// beyond the caller's ctx deadline.
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial tcp: %w", err)
	}
	return certExchangeTCP(ctx, conn, query)
}

// certExchangeTCP writes one framed query and reads one framed reply —
// shared by the direct and the proxy-dialed certificate fetch.
func certExchangeTCP(ctx context.Context, conn net.Conn, query []byte) (*dns.Msg, error) {
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(certFetchTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// The fork-style packed query IS the TCP frame — write it as-is.
	if _, err := conn.Write(query); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	respLen := make([]byte, 2)
	if _, err := io.ReadFull(conn, respLen); err != nil {
		return nil, fmt.Errorf("read length: %w", err)
	}
	packetLen := int(respLen[0])<<8 | int(respLen[1])
	if packetLen > dns.MaxMsgSize {
		return nil, fmt.Errorf("response too large: %d", packetLen)
	}
	// Keep prefix + body together — the fork-style frame is what Unpack wants.
	buf := make([]byte, dns.MsgPrefixSize+packetLen)
	copy(buf, respLen)
	if _, err := io.ReadFull(conn, buf[dns.MsgPrefixSize:]); err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	resp := &dns.Msg{}
	resp.Data = buf
	if err := resp.Unpack(); err != nil {
		return nil, fmt.Errorf("unpack: %w", err)
	}
	return resp, nil
}

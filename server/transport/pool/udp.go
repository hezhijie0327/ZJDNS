// Package pool — UDP socket reuse.
//
// UDPConn multiplexes many in-flight queries over one connected UDP socket,
// demultiplexing responses by a per-protocol match key (plain DNS: the message
// ID; DNSCrypt: the client-nonce prefix echoed in the response header).  This
// amortises the per-query socket()/connect()/close() syscall churn that
// dominated the outbound UDP hot path.  RFC 5452 source-port randomisation is
// preserved by the pool: multiple sockets per upstream, each with its own
// ephemeral port, chosen round-robin via least-loaded.
//
// Cross-talk safety is layered: the read loop routes by the extracted match
// key, and every waiting caller re-verifies the payload it receives (plain:
// response ID + question; DNSCrypt: nonce half + decryption + message ID), so
// a misrouted or injected datagram can never be served as another query's
// response.
package pool

import (
	"context"
	"net"
	"sync"
)

// UDPPool manages a set of reusable UDP sockets per upstream key.
type UDPPool struct {
	poolCore[*UDPConn]

	// wrapTTL and wrapPlain are the two socket wrappers a dial can produce
	// (with and without IP TTL capture).  They are built once per pool so
	// Acquire hands the core a plain func value — no per-call closure on the
	// hot path.
	wrapTTL, wrapPlain connWrapper[*UDPConn]
}

// Tiered payload-buffer pools for the pooled-UDP read loop: the per-response
// make([]byte, n) on the hot path (every plain-UDP, DNSCrypt and
// raw-framed response) is served by a size-classed pool.
const (
	packetBufSmall  = 512   // typical A/AAAA responses
	packetBufMedium = 1500  // Ethernet MTU
	packetBufLarge  = 16384 // DNSSEC responses and DNSCrypt frames — matches the read buffer
)

var (
	packetBufSmallPool  = sync.Pool{New: func() any { b := make([]byte, packetBufSmall); return &b }}
	packetBufMediumPool = sync.Pool{New: func() any { b := make([]byte, packetBufMedium); return &b }}
	packetBufLargePool  = sync.Pool{New: func() any { b := make([]byte, packetBufLarge); return &b }}
)

// drainCollectCh empties a collect channel without blocking, returning each
// queued payload buffer to its tier pool.
func drainCollectCh(ch <-chan collectPacket) {
	for {
		select {
		case pkt, ok := <-ch:
			if !ok {
				// Closed (the conn died): a non-blocking receive on a closed
				// channel is always ready, so without this check the loop
				// spun forever on zero-value packets — one 100% core per
				// dead connection.
				return
			}
			if pkt.Release != nil {
				pkt.Release()
			}
		default:
			return
		}
	}
}

// NewUDPPool creates a UDPPool.  maxTotal caps the live socket count across
// all keys; <= 0 applies the config default for each limit.  extractKey
// derives a response's match key from its raw payload.
func NewUDPPool(maxConns, maxPipe, maxTotal int, extractKey keyExtractor) *UDPPool {
	p := &UDPPool{poolCore: newPoolCore[*UDPConn](maxConns, maxPipe, maxTotal, "UDPPOOL", "socket")}
	p.wrapPlain = func(key string, conn net.Conn, maxPipe int) *UDPConn {
		return newUDPConn(key, conn, maxPipe, false, extractKey)
	}
	p.wrapTTL = func(key string, conn net.Conn, maxPipe int) *UDPConn {
		return newUDPConn(key, conn, maxPipe, true, extractKey)
	}
	return p
}

// Acquire gets a reusable UDP socket, dialing a new one if needed.  wantTTL
// requests IP TTL/HopLimit capture on freshly dialed sockets (hopguard);
// sockets dialed without it serve TTL-less reads (callers treat TTL 0 as
// "not confident"), which avoids the ipttl setup — and its per-packet
// control-message cost — for upstreams that never consume TTL.
func (p *UDPPool) Acquire(ctx context.Context, key, dialAddr string, wantTTL bool, dial dialFunc) (*UDPConn, error) {
	wrap := p.wrapPlain
	if wantTTL {
		wrap = p.wrapTTL
	}
	return p.acquire(ctx, key, dialAddr, dial, wrap)
}

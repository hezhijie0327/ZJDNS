// RawConn and RawPool multiplex concurrent length-prefixed TCP frame
// exchanges (2-byte big-endian length + opaque payload) over a shared
// connection, routing responses by a caller-supplied match key extracted
// from each frame header.  Unlike Conn, no DNS parsing is performed — the
// payloads are opaque.  This serves DNSCrypt over TCP, where the DNS message
// ID is inside the encrypted query and unreachable; the client-nonce prefix
// in the response header is the demultiplexing key, exactly as the UDP pool
// does for DNSCrypt datagrams.  Plain-DNS frames (certificate fetches) route
// by the echoed message ID through the same pool.
package pool

import (
	"context"
	"net"
)

// RawPool manages a set of reusable raw-frame connections per upstream key.
type RawPool struct {
	poolCore[*RawConn]

	// wrap is built once per pool (it closes over extractKey) so Acquire
	// hands the core a plain func value.
	wrap connWrapper[*RawConn]
}

// rawMaxFrame is the largest frame the 16-bit length prefix can represent.
const rawMaxFrame = 0xFFFF

// NewRawPool creates a RawPool.  maxTotal caps the live connection count
// across all keys; <= 0 applies the config default for each limit.
// extractKey derives a response's match key from its raw payload.
func NewRawPool(maxConns, maxPipe, maxTotal int, extractKey keyExtractor) *RawPool {
	p := &RawPool{poolCore: newPoolCore[*RawConn](maxConns, maxPipe, maxTotal, "TCPPOOL", "raw connection")}
	p.wrap = func(key string, conn net.Conn, maxPipe int) *RawConn {
		return newRawConn(key, conn, maxPipe, extractKey)
	}
	return p
}

// Acquire gets a reusable raw-frame connection, dialing a new one if needed.
func (p *RawPool) Acquire(ctx context.Context, key, dialAddr string, dial dialFunc) (*RawConn, error) {
	return p.acquire(ctx, key, dialAddr, dial, p.wrap)
}

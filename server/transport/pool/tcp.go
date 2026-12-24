// Package pool provides RFC 7766 pipelined TCP/DoT and QUIC connection pools
// for multiplexing outbound DNS queries.
package pool

import "context"

// ConnPool manages a set of pipelined TCP connections per upstream server key.
type ConnPool struct {
	poolCore[*Conn]
}

// NewConnPool creates a ConnPool with the specified connection and in-flight
// limits (RFC 7766 pipelining).  maxTotal caps the live connection count
// across all keys; <= 0 applies the config default for each limit.
func NewConnPool(maxConns, maxPipe, maxTotal int) *ConnPool {
	return &ConnPool{poolCore: newPoolCore[*Conn](maxConns, maxPipe, maxTotal, "TCPPOOL", "connection")}
}

// Acquire gets a reusable pipelined connection, dialing a new one if needed.
func (p *ConnPool) Acquire(ctx context.Context, key, dialAddr string, dial dialFunc) (*Conn, error) {
	return p.acquire(ctx, key, dialAddr, dial, newConn)
}

// AcquireBare gets a reusable pipelined connection speaking bare DNS
// records (RFC 8094 §3.3 — the DTLS line) instead of length-prefixed
// frames (RFC 1035 §4.2.2 / RFC 7766).
func (p *ConnPool) AcquireBare(ctx context.Context, key, dialAddr string, dial dialFunc) (*Conn, error) {
	return p.acquire(ctx, key, dialAddr, dial, newBareConn)
}

// AcquireDatagram gets a reusable pipelined connection over UDP with the
// RFC 1035 §4.2.2 length prefix — the DTLCP line (GM/T 0128), whose ZJDNS
// framing is the fork-style Msg.Data.  Transport, not framing, is what the
// keepalive gate reads (RFC 7828 §3.2.1 forbids the option on UDP).
func (p *ConnPool) AcquireDatagram(ctx context.Context, key, dialAddr string, dial dialFunc) (*Conn, error) {
	return p.acquire(ctx, key, dialAddr, dial, newDatagramConn)
}

// WarmUp dials a new connection and adds it to the pool without returning it.
// This is used to pre-establish connections (e.g. TLS handshakes) so the first
// real query doesn't pay the dial latency.  When the pool is at capacity the
// call is a no-op — dead connections are replaced lazily by Acquire's live
// scan, not here.
func (p *ConnPool) WarmUp(ctx context.Context, key, dialAddr string, dial dialFunc) error {
	p.mu.Lock()
	if len(p.conns[key]) >= p.maxConns {
		p.mu.Unlock()
		return nil // pool already full, don't bother
	}
	_, err := p.dialAndAdd(ctx, key, dialAddr, dial, newConn)
	return err
}

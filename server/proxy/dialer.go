// The outbound dial abstraction: every transport dials through a Dialer,
// never through a concrete proxy type.  The nil Dialer means direct dialing
// (the transport falls back to its platform dialer); a non-nil Dialer is a
// proxy path whose handshake is paid once per pooled socket.

package proxy

import (
	"context"
	"net"
)

// Dialer dials outbound connections for transports: TCP streams for the
// stream lines, UDP packet conns for the datagram lines, and connected UDP
// conns for the datagram transports that read IP TTL control messages.
type Dialer interface {
	// DialContext dials a stream (network "tcp") or datagram connection to
	// addr.  For "udp" the returned net.Conn is a connected UDP conn.
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	// DialUDP dials a connected UDP conn to addr — the TTL-capture variant
	// transports use for hopguard; proxies return their relay conn (TTL
	// capture degrades to unavailable there by design).
	DialUDP(ctx context.Context, addr string) (net.Conn, error)
	// ListenPacket opens an unconnected UDP packet conn (SOCKS5 UDP
	// ASSOCIATE relay); the caller writes datagrams and reads replies.
	ListenPacket(ctx context.Context) (net.PacketConn, error)
}

// Closer is the dialer lifecycle: the proxy dialer cache closes evicted
// dialers (local resource cleanup — UDP relay conn close, no network I/O).
type Closer interface {
	Close() error
}

package ktls

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"net"
	"sync"
)

// limitListener caps concurrent connections ABOVE the TLS layer.
type limitListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{} // closed by Close — wakes an Accept parked at the cap
	once sync.Once
}

// limitConn releases its admission slot on Close and keeps the conn
// recognisable as TLS for Go 1.27 net/http: the std server probes the
// ConnectionState / HandshakeContext interfaces (crypto/tls signatures) on
// whatever Accept returns — a plain net.Conn wrapper hides them and the conn
// would be served as plaintext HTTP.
type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

// ConnectionState forwards the eTLS conn's stdlib-compatible state.
func (c *limitConn) ConnectionState() stdtls.ConnectionState {
	if cs, ok := c.Conn.(interface{ ConnectionState() stdtls.ConnectionState }); ok {
		return cs.ConnectionState()
	}
	return stdtls.ConnectionState{}
}

// HandshakeContext forwards net/http's handshake drive to the eTLS conn.
func (c *limitConn) HandshakeContext(ctx context.Context) error {
	if h, ok := c.Conn.(interface {
		HandshakeContext(context.Context) error
	}); ok {
		return h.HandshakeContext(ctx)
	}
	return errors.New("ktls: wrapped conn has no TLS handshake")
}

// Close implements net.Conn, releasing the admission slot exactly once.
func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// NewLimitListener wraps l to admit at most limit concurrent connections
// (limit <= 0 returns l unwrapped).  Unlike dnsutil.NewLimitListener it must
// only wrap TLS-backed listeners (ktls.NewListener output): the admission cap
// for a TLS listener has to sit ABOVE the eTLS layer — below it the wrapping
// conn breaks eTLS's *net.TCPConn requirement and silently disables kernel
// TLS offload.
func NewLimitListener(l net.Listener, limit int) net.Listener {
	if limit <= 0 {
		return l
	}
	return &limitListener{Listener: l, sem: make(chan struct{}, limit), done: make(chan struct{})}
}

// Accept implements net.Listener.  The slot is released when the returned
// connection is closed — the server must close the connection it accepted.
// Close wakes an Accept parked at the cap: a plain semaphore send would hold
// the accept loop hostage for as long as the active connections live (the
// same shape dnsutil.LimitListener solves).
func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		select {
		case <-l.done:
			// Close landed while this Accept held the slot: surface the
			// close so the accept loop exits instead of retrying a dead
			// listener.
			return nil, net.ErrClosed
		default:
		}
		return nil, err
	}
	return &limitConn{Conn: conn, release: func() { <-l.sem }}, nil
}

// Close closes the underlying listener and wakes an Accept parked on the
// admission semaphore.
func (l *limitListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.done) })
	return err
}

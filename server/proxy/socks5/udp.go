package socks5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/hostresolve"
)

// ---------------------------------------------------------------------------
// PacketConn wrapper — transparent SOCKS5 UDP header handling
//
// The underlying *net.UDPConn is connected to the SOCKS5 relay, so we use
// Read/Write directly (not ReadFrom/WriteTo). Each datagram is wrapped in
// a SOCKS5 UDP header on write and unwrapped on read.
// ---------------------------------------------------------------------------

type socks5PacketConn struct {
	conn *net.UDPConn
	done func() // called on Close to tear down the relay
}

// ---------------------------------------------------------------------------
// net.Conn wrapper — for protocols that expect direct Read/Write on a
// SOCKS5 UDP relay (e.g. DNSCrypt).  Mirrors golang.org/x/net/proxy's
// Dial("udp", addr) which returns a net.Conn.
// ---------------------------------------------------------------------------

// socks5UDPConn wraps a dedicated SOCKS5 UDP relay as a net.Conn.
type socks5UDPConn struct {
	conn *net.UDPConn
	addr *net.UDPAddr
	done func() // called on Close to tear down the relay
}

// socks5ReadBufPool reuses 64 KB buffers for SOCKS5 UDP reads, avoiding a
// per-connection 64 KB heap allocation from an embedded array.
var socks5ReadBufPool = sync.Pool{
	New: func() any { b := make([]byte, socks5MaxReadBuf); return &b },
}

// ListenPacket returns a net.PacketConn that sends and receives UDP datagrams
// through the SOCKS5 proxy's UDP relay (RFC 1928 §7).
//
// Each call establishes its own independent UDP relay (TCP control connection +
// UDP ASSOCIATE).  This avoids the shared-socket problem where one caller's
// Close() would break every other concurrent caller using the same proxy.
//
// For callers that need a net.Conn instead (e.g. DNSCrypt), use DialUDP which
// returns a socks5UDPConn with Read/Write semantics.
// NOTE: caller must Close() the returned PacketConn to stop the monitor
// goroutine and release TCP/UDP relay resources. Dropping without Close() leaks.
func (d *Dialer) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	// Create a fresh, independent dialer so the relay is not shared.
	// NOTE: Each call does a full TCP dial + SOCKS5 handshake, which is
	// expensive. A pool could amortize this but would reintroduce the
	// shared-socket problem. This tradeoff is intentional.
	fresh := &Dialer{
		proxyAddr: d.proxyAddr,
		username:  d.username,
		password:  d.password,
		timeout:   d.timeout,
	}
	if err := fresh.establishUDPRelay(ctx); err != nil {
		return nil, err
	}
	// The monitor goroutine can tear down the relay (udpConn=nil) if the
	// proxy closes the TCP control connection — capture under the lock.
	fresh.mu.RLock()
	conn := fresh.udpConn
	fresh.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("UDP relay torn down before use")
	}
	return &socks5PacketConn{
		conn: conn,
		done: func() { _ = fresh.Close() },
	}, nil
}

func (d *Dialer) establishUDPRelay(ctx context.Context) error {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline && d.timeout > 0 {
		// No context deadline — fall back to the Dialer's own timeout so a
		// stalled proxy cannot block the dial/negotiation forever. The
		// derived deadline bounds the WHOLE negotiation (TCP dial +
		// handshake + UDP relay dial), not just the first dial.
		deadline = time.Now().Add(d.timeout)
		hasDeadline = true
	}
	if hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	dialer := net.Dialer{Timeout: d.timeout}
	if hasDeadline {
		dialer.Timeout = time.Until(deadline)
	}
	ctrlConn, err := dialer.DialContext(ctx, "tcp", d.proxyAddr)
	if err != nil {
		return fmt.Errorf("dial proxy for UDP relay: %w", err)
	}

	if hasDeadline {
		if err := ctrlConn.SetDeadline(deadline); err != nil {
			_ = ctrlConn.Close()
			return err
		}
	}

	if err := d.handshake(ctrlConn); err != nil {
		_ = ctrlConn.Close()
		return err
	}

	// RFC 1928 §7: UDP ASSOCIATE with 0.0.0.0:0 requests the proxy to allocate a relay.
	req := buildSOCKS5Request(socks5CmdUDP, "0.0.0.0", 0)
	if _, err := ctrlConn.Write(req); err != nil {
		_ = ctrlConn.Close()
		return fmt.Errorf("send UDP ASSOCIATE: %w", err)
	}

	resp := make([]byte, 4) // VER | REP | RSV | ATYP
	if _, err := io.ReadFull(ctrlConn, resp); err != nil {
		_ = ctrlConn.Close()
		return fmt.Errorf("read UDP ASSOCIATE response: %w", err)
	}
	if resp[1] != socks5RepSuccess {
		_ = ctrlConn.Close()
		return fmt.Errorf("%w: UDP ASSOCIATE %s", ErrSOCKS5CmdRejected, repString(resp[1]))
	}
	if resp[0] != socks5Version {
		_ = ctrlConn.Close()
		return fmt.Errorf("%w: UDP ASSOCIATE reply version %d", ErrSOCKS5Version, resp[0])
	}
	if resp[2] != socks5RSV {
		_ = ctrlConn.Close()
		return fmt.Errorf("%w: non-zero RSV byte %#x", ErrSOCKS5BadReply, resp[2])
	}

	relay, err := readAddress(ctx, ctrlConn, resp[3])
	if err != nil {
		_ = ctrlConn.Close()
		return fmt.Errorf("read relay address: %w", err)
	}

	// Non-standard implementations (v2ray/xray) bind the UDP relay on the
	// same port as the TCP proxy.  Handle BND.ADDR=0.0.0.0 and BND.PORT=0
	// by falling back to the proxy's own address.
	proxyHost, proxyPortStr, _ := net.SplitHostPort(d.proxyAddr) // _ = error: d.proxyAddr is built by JoinHostPort
	if relay.IP == nil || relay.IP.IsUnspecified() {
		if ip := net.ParseIP(proxyHost); ip != nil {
			relay.IP = ip
		} else if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", proxyHost); err == nil && len(ips) > 0 {
			// Hostname-configured proxy: resolve before falling back, otherwise
			// the relay would target 0.0.0.0 (localhost) instead of the proxy.
			relay.IP = ips[0]
		}
	}
	if relay.Port == 0 {
		if p, err := strconv.Atoi(proxyPortStr); err == nil {
			relay.Port = p
		}
	}

	// Use a connected UDP socket to the relay (same approach as mosdns-x).
	// A connected socket allows us to use Read/Write directly and the OS
	// filters out stray datagrams. Note: dialer.Timeout was computed before
	// the TCP dial + handshake, so it is stale — DialContext falls back to
	// the caller's ctx deadline, keeping the total negotiation bounded.
	rawConn, err := dialer.DialContext(ctx, "udp", relay.String())
	if err != nil {
		_ = ctrlConn.Close()
		return fmt.Errorf("dial UDP relay %s: %w", relay.String(), err)
	}
	udpConn, ok := rawConn.(*net.UDPConn)
	if !ok {
		_ = rawConn.Close()
		_ = ctrlConn.Close()
		return errors.New("UDP dial did not return *net.UDPConn")
	}

	// Clear deadline on the control connection — it must stay alive but idle.
	_ = ctrlConn.SetDeadline(time.Time{})

	d.ctrlConn = ctrlConn
	d.udpConn = udpConn
	d.relayAddr = relay

	// Monitor the control connection.  When the proxy closes the TCP connection
	// or cleanupLocked calls Close(), Read returns and the goroutine cleans up.
	// A single goroutine suffices because cleanupLocked already closes ctrlConn,
	// which unblocks this Read — no need for a separate signal channel.
	go func() {
		defer zdnsutil.HandlePanic("SOCKS5 UDP relay")
		var buf [1]byte
		_, _ = ctrlConn.Read(buf[:])
		d.mu.Lock()
		if d.ctrlConn == ctrlConn {
			d.cleanupLocked()
		}
		d.mu.Unlock()
	}()

	return nil
}

func (d *Dialer) cleanupLocked() {
	if d.ctrlConn != nil {
		_ = d.ctrlConn.Close()
		d.ctrlConn = nil
	}
	if d.udpConn != nil {
		_ = d.udpConn.Close()
		d.udpConn = nil
	}
	d.relayAddr = nil
}

// DialUDP establishes a new UDP connection to targetAddr through the
// SOCKS5 proxy — each call creates a fresh UDP ASSOCIATE and returns an
// independent net.Conn.  Matches golang.org/x/net/proxy.Dialer.Dial("udp").
func (d *Dialer) DialUDP(ctx context.Context, targetAddr string) (net.Conn, error) {
	// Create a fresh, independent dialer so the relay is not shared.
	fresh := &Dialer{
		proxyAddr: d.proxyAddr,
		username:  d.username,
		password:  d.password,
		timeout:   d.timeout,
	}
	if err := fresh.establishUDPRelay(ctx); err != nil {
		return nil, err
	}
	// The monitor goroutine can tear down the relay (udpConn=nil) if the
	// proxy closes the TCP control connection — capture under the lock.
	fresh.mu.RLock()
	conn := fresh.udpConn
	fresh.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("UDP relay torn down before use")
	}
	// Note: the SOCKS5 UDP header carries the resolved IP instead of the
	// domain — standard proxies are indifferent; only proxies that resolve
	// targets themselves see a change.
	udpAddr, err := hostresolve.Default.ResolveUDPAddr(ctx, targetAddr)
	if err != nil {
		_ = fresh.Close()
		return nil, fmt.Errorf("resolve target %s: %w", targetAddr, err)
	}
	return &socks5UDPConn{
		conn: conn,
		addr: udpAddr,
		done: func() { _ = fresh.Close() },
	}, nil
}

// ReadFrom reads a datagram from the relay, strips the SOCKS5 UDP header,
// and returns the payload with the real source address.
func (c *socks5PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buf, ok := socks5ReadBufPool.Get().(*[]byte)
	if !ok {
		return 0, nil, errors.New("socks5 read buffer pool type error")
	}
	nr, err := c.conn.Read((*buf))
	// Zero only the used prefix, not the whole 64KB buffer.
	defer func() { clear((*buf)[:nr]); socks5ReadBufPool.Put(buf) }()
	if err != nil {
		// Keep the net.Error identity (timeout) intact: gotlcp's DTLCP
		// client type-asserts read timeouts with `err.(net.Error)` and
		// retransmits only when the assertion succeeds.  Wrapping with
		// fmt.Errorf breaks the assertion, so a proxied DTLCP handshake
		// would fail instead of retransmitting.
		if _, ok := err.(net.Error); ok { //nolint:errorlint // deliberate: the peer (gotlcp) type-asserts net.Error — wrapping would break its retransmit path
			return 0, nil, err
		}
		return 0, nil, fmt.Errorf("read: %w", err)
	}

	dg, srcAddr, err := parseDatagram((*buf)[:nr])
	if err != nil {
		// The datagram is consumed — the caller can only skip it (the DNS
		// consumer loop discards strays; a DTLCP record layer treats the
		// non-net.Error sentinel as fatal, same as the wrapped form).
		return 0, nil, ErrSOCKS5Datagram
	}
	// The datagram is already consumed from the socket; copy the prefix that
	// fits (net.UDPConn truncation semantics) rather than dropping it — a
	// caller retrying with a larger buffer would block on the NEXT datagram.
	n = copy(p, dg.data)
	return n, srcAddr, nil
}

// WriteTo wraps data in a SOCKS5 UDP header and sends it through the
// connected relay socket.
func (c *socks5PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return 0, fmt.Errorf("expected *net.UDPAddr, got %T", addr)
	}

	headerLen := datagramHeaderLen(udpAddr)
	totalLen := headerLen + len(p)
	if totalLen > socks5MaxReadBuf {
		return 0, fmt.Errorf("datagram too large: %d bytes", totalLen)
	}

	var buf []byte
	if totalLen <= socks5WriteBufSize {
		bp, ok := socks5WritePool.Get().(*[]byte)
		if !ok {
			return 0, errors.New("socks5 write pool type error")
		}
		buf = (*bp)[:totalLen]
		defer socks5WritePool.Put(bp)
	} else {
		buf = make([]byte, totalLen)
	}

	writeDatagramHeader(buf, udpAddr)
	copy(buf[headerLen:], p)

	nw, err := c.conn.Write(buf)
	if err != nil {
		return 0, fmt.Errorf("write: %w", err)
	}
	if nw < headerLen {
		return 0, fmt.Errorf("short write: %d < %d", nw, headerLen)
	}
	return nw - headerLen, nil
}

func (c *socks5PacketConn) Close() error {
	if c.done != nil {
		c.done()
	}
	return nil
}

func (c *socks5PacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *socks5PacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *socks5PacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *socks5PacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *socks5UDPConn) Read(p []byte) (n int, err error) {
	buf, ok := socks5ReadBufPool.Get().(*[]byte)
	if !ok {
		return 0, errors.New("socks5 read buffer pool type error")
	}
	nr, err := c.conn.Read((*buf))
	// Zero only the used prefix, not the whole 64KB buffer.
	defer func() { clear((*buf)[:nr]); socks5ReadBufPool.Put(buf) }()
	if err != nil {
		// Keep the net.Error identity (timeout) intact — same discipline as
		// ReadFrom above: a consumer that type-asserts read errors with a
		// bare `err.(net.Error)` (gotlcp's DTLCP client does on its PacketConn
		// reads) must keep working through this Read too.
		if _, ok := err.(net.Error); ok { //nolint:errorlint // deliberate: consumers type-assert net.Error — wrapping would break them (same as ReadFrom)
			return 0, err
		}
		return 0, fmt.Errorf("read: %w", err)
	}

	dg, _, err := parseDatagram((*buf)[:nr])
	if err != nil {
		return 0, ErrSOCKS5Datagram
	}
	// Copy the prefix that fits (net.UDPConn truncation semantics); the
	// datagram is already consumed and cannot be retried.
	return copy(p, dg.data), nil
}

func (c *socks5UDPConn) Write(p []byte) (n int, err error) {
	headerLen := datagramHeaderLen(c.addr)
	totalLen := headerLen + len(p)
	if totalLen > socks5MaxReadBuf {
		return 0, fmt.Errorf("datagram too large: %d bytes", totalLen)
	}

	var buf []byte
	if totalLen <= socks5WriteBufSize {
		bp, ok := socks5WritePool.Get().(*[]byte)
		if !ok {
			return 0, errors.New("socks5 write pool type error")
		}
		buf = (*bp)[:totalLen]
		defer socks5WritePool.Put(bp)
	} else {
		buf = make([]byte, totalLen)
	}

	writeDatagramHeader(buf, c.addr)
	copy(buf[headerLen:], p)

	nw, err := c.conn.Write(buf)
	if err != nil {
		return 0, err
	}
	if nw < headerLen {
		return 0, fmt.Errorf("short write: %d < %d", nw, headerLen)
	}
	return nw - headerLen, nil
}

func (c *socks5UDPConn) Close() error                       { c.done(); return nil }
func (c *socks5UDPConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *socks5UDPConn) RemoteAddr() net.Addr               { return c.addr }
func (c *socks5UDPConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *socks5UDPConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *socks5UDPConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

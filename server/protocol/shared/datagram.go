// The RFC 8094 datagram server: the read/serve/write loop shared by
// DNS-over-DTLS and DNS-over-DTLCP.

package shared

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/log"
	"zjdns/internal/pool"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// DatagramConfig carries what the datagram transports differ in.
type DatagramConfig struct {
	// Prefix is the canonical log component ("TLS", "TLCP").
	Prefix string
	// Name is the transport as the debug lines name it ("DTLS", "DTLCP").
	Name string
	// Meta is the request metadata every query of the connection carries;
	// ServeDatagrams fills in ClientIP.
	Meta *edns.RequestMeta
	// IdleTimeout bounds the wait for a datagram (RFC 8094 §3.3): an idle
	// connection is closed instead of holding its goroutine forever.
	IdleTimeout time.Duration
	// Write sends one response and returns false to close the connection.
	// It owns the response — returning it to its pool.
	Write func(conn net.Conn, resp *dns.Msg) bool
}

// ServeDatagrams reads RFC 8094 datagrams from conn.  Each carries one framed
// DNS message — a 2-byte big-endian length prefix (RFC 1035 §4.2.2) followed
// by the payload — and must arrive in a single Read.  Queries are served on
// bounded worker goroutines (DefaultMaxPipe) so one slow upstream does not
// stall the connection; writes are serialized by a per-connection mutex
// (datagram protocol — no stream-ordering hazard).  It returns on idle
// timeout, a fatal read error or a failed write.  The caller owns conn.
func ServeDatagrams(conn net.Conn, handler edns.DNSHandler, cfg *DatagramConfig) {
	prefix, name := cfg.Prefix, cfg.Name
	remote := conn.RemoteAddr()
	meta := cfg.Meta
	meta.ClientIP = zdnsutil.ClientIPFromAddr(remote)
	workerLabel := name + " query worker"
	write := cfg.Write

	workerCap := make(chan struct{}, config.DefaultMaxPipe)
	var writeMu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait() // pending workers may still write; conn is closed after

	for {
		// When the deadline fires, Read returns a timeout error and the
		// connection is closed.  pion/dtls sends a fatal alert on close.
		if err := conn.SetReadDeadline(time.Now().Add(cfg.IdleTimeout)); err != nil {
			// A closed/underlying-dead conn fails every deadline set — retrying
			// would spin the loop at 100% CPU forever; the conn is done.
			if log.IsDebug() {
				log.Debugf("%s: %s SetReadDeadline failed: %v", prefix, name, err)
			}
			return
		}

		// Fresh pooled buffer per datagram — ownership transfers to the
		// worker goroutine, so the read loop must not reuse it.
		buf := pool.DefaultBuffer.Get()
		n, err := conn.Read(buf)
		if err != nil {
			pool.DefaultBuffer.Put(buf)
			if errors.Is(err, io.ErrShortBuffer) {
				// A record larger than the buffer from a handshaked client
				// is a protocol violation — pion re-returns ErrShortBuffer
				// forever, so close the connection.
				if log.IsDebug() {
					log.Debugf("%s: closing %s connection remote=%s: record too large for buffer", prefix, name, remote)
				}
				return
			}
			// A read-deadline expiry means the peer went idle — close the
			// connection instead of retrying forever (the deadline error
			// is classified as temporary by IsTemporaryError, and without
			// this check the loop re-armed the deadline and spun, holding
			// an errgroup slot per zombie connection).
			if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
				return
			}
			if !zdnsutil.IsTemporaryError(err) {
				return
			}
			continue
		}

		// Parse 2-byte length prefix (RFC 1035 §4.2.2).  DTLS records provide
		// datagram boundaries — the inner prefix mirrors DoT framing and is
		// not required by RFC 8094.
		if n < zdnsutil.DNSFramePrefixLen {
			pool.DefaultBuffer.Put(buf)
			continue
		}
		msgLen := binary.BigEndian.Uint16(buf[:zdnsutil.DNSFramePrefixLen])
		if int(msgLen)+zdnsutil.DNSFramePrefixLen > n {
			if log.IsDebug() {
				log.Debugf("%s: %s short read: want %d + 2, got %d", prefix, name, msgLen, n)
			}
			pool.DefaultBuffer.Put(buf)
			continue
		}

		query := pool.DefaultMessage.Get()
		// Keep prefix + body together — the fork-style frame is what Unpack wants.
		query.Data = buf[:zdnsutil.DNSFramePrefixLen+msgLen]
		if err := query.Unpack(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s: %s unpack failed: %v", prefix, name, err)
			}
			pool.DefaultMessage.Put(query)
			pool.DefaultBuffer.Put(buf)
			continue
		}

		// Non-blocking worker admission: a saturated client connection drops
		// the datagram (the client retransmits) instead of stalling the read
		// loop for every other in-flight query.
		select {
		case workerCap <- struct{}{}:
		default:
			pool.DefaultMessage.Put(query)
			pool.DefaultBuffer.Put(buf)
			continue
		}

		wg.Add(1)
		go func(query *dns.Msg, buf []byte) {
			defer zdnsutil.HandlePanic(workerLabel)
			defer wg.Done()
			defer pool.DefaultMessage.Put(query)
			defer pool.DefaultBuffer.Put(buf)

			// The slot bounds handler concurrency only and is released once
			// the handler returns, before the response is written: a client
			// frees its own pipeline slot the moment it reads a response, so
			// a slot freed after the write races the client's next datagram
			// and drops it — one full-timeout stall per DTLS cold start, since
			// the upstream client does not retransmit.
			response := func() *dns.Msg {
				defer func() { <-workerCap }()
				response := handler.ServeDNS(query, meta)
				if response == query { //nolint:revive // identity guard: ServeDNS must never return the request
					return nil
				}
				return response
			}()
			if response == nil {
				return
			}
			writeMu.Lock()
			ok := write(conn, response)
			writeMu.Unlock()
			if !ok {
				// Write error — close so the read loop exits and queued
				// workers fail fast.
				_ = conn.Close()
			}
		}(query, buf)
	}
}

// The RFC 8094 datagram server: the read/serve/write loop shared by
// DNS-over-DTLS and DNS-over-DTLCP.

package shared

import (
	"context"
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
	// framed selects the wire form the query used (RFC 1035 §4.2.2 length
	// prefix or RFC 8094 §3.3 bare).  It owns the response — returning it
	// to its pool.
	Write func(conn net.Conn, resp *dns.Msg, framed bool) bool
}

// ServeDatagrams reads DNS datagrams from conn.  Each carries one DNS
// message in either form: the RFC 1035 §4.2.2 2-byte length prefix (the
// DoT-style frame) or the bare message RFC 8094 §3.3 delivers as ordinary
// application data — a record counts as framed only when the prefix
// accounts for the whole datagram.  The reply mirrors the query's framing.
// Queries are served on bounded worker goroutines (DefaultMaxPipe) so one
// slow upstream does not stall the connection; writes are serialized by a
// per-connection mutex (datagram protocol — no stream-ordering hazard).
// It returns on idle timeout, a fatal read error or a failed write.  The
// caller owns conn.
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
		// connection is closed.  RFC 8094 §3 wants a fatal alert before the
		// state is destroyed — pion/dtls v4 and gotlcp both emit
		// close_notify on Close and export no way to send a fatal alert.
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
				// A peer that goes away ends the connection quietly.
				if log.IsDebug() {
					log.Debugf("%s: %s read failed: %v — closing connection", prefix, name, err)
				}
				return
			}
			// Transient: a Debug line and a bounded pause, so an error that
			// never clears cannot spin the connection loop.
			zdnsutil.ReadRetry(context.Background(), prefix, name+" read", err)
			continue
		}

		// A record is RFC 1035 §4.2.2-framed only when the 2-byte prefix
		// accounts for the whole datagram; RFC 8094 §3.3 clients send the
		// bare DNS message instead.  Bare messages are wrapped in the
		// fork-style prefix in place (the pooled buffer carries room for
		// the 2-byte shift — zero alloc), and the reply mirrors the query.
		framed := n >= int(zdnsutil.DNSFramePrefixLen) &&
			int(binary.BigEndian.Uint16(buf))+int(zdnsutil.DNSFramePrefixLen) == n
		frameBare := func() {
			copy(buf[zdnsutil.DNSFramePrefixLen:], buf[:n])
			//nolint:gosec // G115: DNS datagram — read length is bounded by the pooled buffer (SecureBufferSize)
			binary.BigEndian.PutUint16(buf, uint16(n))
			n += int(zdnsutil.DNSFramePrefixLen)
			framed = false
		}
		if !framed {
			if n+int(zdnsutil.DNSFramePrefixLen) > len(buf) {
				if log.IsDebug() {
					log.Debugf("%s: %s bare message too large to frame: %d bytes", prefix, name, n)
				}
				pool.DefaultBuffer.Put(buf)
				continue
			}
			frameBare()
		}

		query := pool.DefaultMessage.Get()
		// Keep prefix + body together — the fork-style frame is what Unpack wants.
		query.Data = buf[:n]
		err = query.Unpack()
		// The prefix test is a heuristic: a bare query whose message ID equals
		// its own length minus the prefix passes it, and its body never unpacks
		// (1 query in 65536 — a full client budget per miss, since the RFC 8094
		// client does not retransmit).  A failed framed read falls back to the
		// bare reading; Unpack rebuilds every section, so the message is reused.
		if err != nil && framed && n+int(zdnsutil.DNSFramePrefixLen) <= len(buf) {
			frameBare()
			query.Data = buf[:n]
			err = query.Unpack()
		}
		if err != nil {
			if log.IsDebug() {
				log.Debugf("%s: %s unpack failed: %v", prefix, name, err)
			}
			// Deliberately silent: answering FORMERR (the plain-UDP and
			// stream twins do, RFC 8906) would require sealing a response
			// under the peer's session state, which a failed unpack may
			// not have — and the RFC 8094 client does not retransmit, so
			// the silence costs one budgeted wait, not a loop.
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
		go func(query *dns.Msg, buf []byte, framed bool) {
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
			ok := write(conn, response, framed)
			writeMu.Unlock()
			if !ok {
				// Write error — close so the read loop exits and queued
				// workers fail fast.
				_ = conn.Close()
			}
		}(query, buf, framed)
	}
}

// WriteBareDTLSFrame is zdnsutil.WriteDTLSFrame's bare twin for RFC 8094
// §3.3 clients that sent a bare query: resp.Data is fork-style (2-byte
// prefix + message), so the same PMTU truncation runs and the message bytes
// are written WITHOUT the prefix.  safeMax is the transport payload budget
// (PMTU minus overhead, computed by the caller); maxLen caps the 16-bit
// message length.  Returns false only on a write error (the connection is
// unusable); dropped responses return true so the connection keeps serving.
func WriteBareDTLSFrame(conn net.Conn, resp *dns.Msg, safeMax, maxLen int, label string) bool {
	if resp == nil {
		return true
	}
	wire := resp.Data
	if len(wire) == 0 {
		if err := resp.Pack(); err != nil {
			if log.IsDebug() {
				log.Debugf("%s pack failed: %v", label, err)
			}
			return true
		}
		wire = resp.Data
	}
	if len(wire)-dns.MsgPrefixSize > safeMax {
		wire = zdnsutil.TruncateWire(wire)
	}
	if len(wire)-dns.MsgPrefixSize > maxLen {
		if log.IsDebug() {
			log.Debugf("%s response too large (%d bytes)", label, len(wire)-dns.MsgPrefixSize)
		}
		return true
	}

	if _, err := conn.Write(wire[dns.MsgPrefixSize:]); err != nil {
		if log.IsDebug() {
			log.Debugf("%s write failed: %v", label, err)
		}
		return false
	}
	return true
}

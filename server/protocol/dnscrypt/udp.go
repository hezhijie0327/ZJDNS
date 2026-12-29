package dnscrypt

import (
	"bytes"
	"context"
	"net"
	"time"
	"zjdns/config"
	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/internal/stats"
	"zjdns/server/protocol/shared"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// responseWriter is the interface for writing encrypted responses.
type responseWriter interface {
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	WriteMsg(ctx context.Context, m *dns.Msg) error
}

// udpResponseWriter writes DNSCrypt-encrypted responses over UDP.
// conn is net.PacketConn so it works with both a dedicated *net.UDPConn
// (standalone mode) and a shared DemuxPacketConn (shared-port mode).
type udpResponseWriter struct {
	conn    net.PacketConn
	addr    net.Addr
	req     *dns.Msg
	query   *dnscryptcrypto.EncryptedQuery
	encrypt func(m *dns.Msg, q *dnscryptcrypto.EncryptedQuery, isUDP bool) ([]byte, error)
	// replyOOB is the query's captured pktinfo (standalone mode), marshalled
	// for send — the RFC 2181 §4.1 reply source.  The shared-port conn pins
	// the source in its own WriteTo; nil degrades to kernel-selected.
	replyOOB []byte
}

func (w *udpResponseWriter) LocalAddr() net.Addr  { return w.conn.LocalAddr() }
func (w *udpResponseWriter) RemoteAddr() net.Addr { return w.addr }

func (w *udpResponseWriter) WriteMsg(_ context.Context, m *dns.Msg) error {
	dnscryptcrypto.Normalize("udp", w.req, m, w.query.ClientQueryLen)
	res, err := w.encrypt(m, w.query, true)
	if err != nil {
		return err
	}
	return writeUDPFromCapture(w.conn, res, w.addr, w.replyOOB)
}

// writeUDPFromCapture writes one UDP reply sourced from the query's captured
// packet destination (RFC 2181 §4.1).  Dedicated sockets take the pktinfo
// control message; the shared DemuxPacketConn pins the source in its own
// WriteTo; without a capture the kernel selects the source (documented
// degradation where the platform has no pktinfo).
func writeUDPFromCapture(pc net.PacketConn, res []byte, addr net.Addr, replyOOB []byte) error {
	if udpConn, ok := pc.(*net.UDPConn); ok && len(replyOOB) > 0 {
		_, err := shared.WriteToSrc(udpConn, res, addr, replyOOB)
		return err
	}
	_, err := pc.WriteTo(res, addr)
	return err
}

// HandleSharedUDPPacket processes a single UDP datagram received via a
// shared-port listener.  pc is the shared socket used for writing responses;
// src is the client address.  This is the shared-port counterpart of
// handleUDPPacket: the same decrypt/encrypt/handshake logic, but the
// response writer targets the shared socket instead of a dedicated one
// (which pins the RFC 2181 §4.1 reply source itself).
func (s *Server) HandleSharedUDPPacket(ctx context.Context, b []byte, src net.Addr, pc net.PacketConn) {
	s.processUDPPacket(ctx, b, src, pc, nil)
}

// HandleSharedUDPPacketSaturated is the shared-port twin of handleSaturated:
// the per-client queue is full, so only instant work runs inline — a relay
// query is a full upstream round trip on the drain goroutine and drops
// (AGENTS.md: the worker-saturation path drops relay queries).
func (s *Server) HandleSharedUDPPacketSaturated(ctx context.Context, b []byte, src net.Addr, pc net.PacketConn) {
	s.handleSaturated(ctx, b, src, pc, nil)
}

// serveUDP reads and handles DNSCrypt UDP messages.
func (s *Server) serveUDP(ctx context.Context, udpConn *net.UDPConn) {
	defer zdnsutil.HandlePanic("DNSCrypt UDP server")

	// RFC 2181 §4.1 destination capture: replies leave from the address the
	// client queried.  nil capture = pktinfo unavailable (Windows) — reads
	// degrade to plain ReadFromUDP and replies keep the kernel-selected
	// source (documented degradation).
	capture, err := shared.NewUDPCapture(udpConn)
	if err != nil {
		log.Infof("DNSCRYPT: UDP destination capture unavailable on %s: %v — replies use the kernel-selected source (RFC 2181 §4.1 degraded)", udpConn.LocalAddr(), err)
		capture = nil
	}

	// Add under s.mu: Shutdown swaps s.wg under the same lock, so Add either
	// joins the waited group or the fresh (cancelled) one — never races the
	// previous group's Wait — same discipline as the wg.Go calls below.
	s.mu.Lock()
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	buf := pool.DefaultBuffer.Get()
	// Single deferred Put covers every exit path, including panics recovered
	// by HandlePanic — per-path Puts leak the pooled buffer on panic.
	defer func() { pool.DefaultBuffer.Put(buf) }()

	for s.isStarted() {
		select {
		case <-ctx.Done():
			return
		default:
		}

		if err := udpConn.SetReadDeadline(time.Now().Add(defaultReadTimeout)); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: UDP SetReadDeadline failed: %v", err)
			}
		}

		var n int
		var addr *net.UDPAddr
		var recvOOB []byte
		var oobBuf *[]byte
		var err error
		if capture != nil {
			n, addr, recvOOB, oobBuf, err = capture.ReadFrom(buf)
		} else {
			n, addr, err = udpConn.ReadFromUDP(buf)
		}
		if err != nil {
			shared.ReleaseOOB(oobBuf)
			if !s.isStarted() {
				return
			}
			if zdnsutil.IsTemporaryError(err) {
				// Transient: a Debug line and a short pause, so an error
				// that never clears cannot spin the read loop.
				zdnsutil.ReadRetry(ctx, "DNSCRYPT", "UDP read", err)
				continue
			}
			zdnsutil.ReadStop("DNSCRYPT", "UDP read", err)
			return
		}
		// Marshalled once per query; travels immutably to the reply write.
		replyOOB := shared.SourceReplyOOB(recvOOB)
		shared.ReleaseOOB(oobBuf)

		if n < dnscryptcrypto.MinDNSPacketSize {
			continue
		}

		// Transfer buffer ownership to the handler goroutine and obtain
		// a fresh buffer for the next read iteration.  The goroutine
		// returns the buffer to the pool via defer.
		packet := buf[:n]
		buf = pool.DefaultBuffer.Get()

		select {
		case s.workerCap <- struct{}{}:
		default:
			// Worker pool saturated: process cheap work inline instead of
			// silently dropping — a drop makes the client wait out its full
			// query timeout, multiplying load.  A cert handshake is fast (no
			// middleware chain); an encrypted query gets a SERVFAIL so the
			// client recovers in one RTT.
			s.handleSaturated(ctx, packet, addr, udpConn, replyOOB)
			pool.DefaultBuffer.Put(packet)
			continue
		}

		// wg.Go must run under s.mu: Shutdown swaps s.wg under the same lock
		// (server.go) and then Waits on the previous group. Adding under the
		// lock guarantees Add either joins the waited group or the fresh
		// (cancelled) one — never an Add-during-Wait on the swapped-out group.
		// A READ lock suffices: concurrent Adds are safe (WaitGroup is
		// internally synchronized), and Shutdown's write lock waits for this
		// critical section before swapping, so the Add can never land on the
		// swapped-out group after Wait started.
		s.mu.RLock()
		s.wg.Go(func() {
			defer zdnsutil.HandlePanic("DNSCrypt UDP handler")
			defer pool.DefaultBuffer.Put(packet)
			defer func() { <-s.workerCap }()
			s.handleUDPPacket(ctx, packet, addr, udpConn, replyOOB)
		})
		s.mu.RUnlock()
	}
}

// handleSaturated processes a packet inline in the read loop when the worker
// pool is at capacity.  It must not block meaningfully: decryption is fast
// (shared-key cache) and the middleware chain is never invoked — the query is
// answered SERVFAIL, the handshake served from the current cert window.
// replyOOB is the standalone read loop's captured pktinfo (nil on the
// shared-port path — the DemuxPacketConn pins the source in its WriteTo).
func (s *Server) handleSaturated(ctx context.Context, b []byte, addr net.Addr, pc net.PacketConn, replyOOB []byte) {
	if len(b) < dnscryptcrypto.MinDNSPacketSize {
		return // short-datagram gate, mirrors processUDPPacket
	}
	if s.relayHandles(b) {
		// Relay forwarding is a full upstream round trip bounded by
		// DefaultDNSCryptRelayTimeout — never "cheap work" — and this runs
		// on the read loop: serving it inline would stall every later
		// datagram on this socket for up to the whole relay timeout.  Drop;
		// the payload is opaque (no instant SERVFAIL is possible), so the
		// client retries on its own clock.  The drop is an error outcome in
		// the relay's stats.
		s.recordRelay(config.ProtoDNSCryptRelay, stats.ResultError, time.Now())
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: relay query from %s dropped — worker pool saturated", addr)
		}
		return
	}
	if s.relayMode == relayModeRelay {
		// Pure relay (draft-denis-dprive-dnscrypt §10.3): the overload
		// path refuses regular queries exactly like the worker path.
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: regular query from %s refused — pure relay listener", addr)
		}
		return
	}
	if !s.hasClientMagic(b[:dnscryptcrypto.ClientMagicSize]) && !bytes.Equal(b[:dnscryptcrypto.PQResumeMagicLen], dnscryptcrypto.PQResumeMagic[:]) {
		// Certificate handshake — cheap, serve it.  An oversized reply is
		// truncated with TC (§11.3), never dropped silently: the client
		// retries over TCP instead of waiting out its timeout.
		reply, err := s.handleHandshake(b, true)
		if err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: saturated handshake failed: %v", err)
			}
			return
		}
		reply = fitCertReplyToQuery(reply, len(b))
		if reply == nil {
			return
		}
		if err := writeUDPFromCapture(pc, reply, addr, replyOOB); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: UDP write to %s failed: %v", addr, err)
			}
		}
		return
	}

	m, q, err := s.decrypt(b)
	if err != nil {
		return
	}
	// decrypt allocates from pool.DefaultMessage — return it once the
	// overload response (which reads m via the response writer) is out.
	defer pool.DefaultMessage.Put(m)
	resp := &dns.Msg{}
	zdnsutil.SetReply(resp, m)
	resp.Rcode = dns.RcodeServerFailure
	rw := &udpResponseWriter{
		conn:     pc,
		addr:     addr,
		req:      m,
		query:    q,
		encrypt:  s.encrypt,
		replyOOB: replyOOB,
	}
	if err := rw.WriteMsg(ctx, resp); err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: overload SERVFAIL write to %s failed: %v", addr, err)
		}
	}
}

// processUDPPacket is the shared core for both handleUDPPacket (standalone
// mode, pc=*net.UDPConn) and HandleSharedUDPPacket (shared-port mode,
// pc=DemuxPacketConn).  It handles encrypted queries and certificate
// handshakes, writing responses via pc.WriteTo.  replyOOB is the standalone
// read loop's captured pktinfo (nil on the shared-port path — the
// DemuxPacketConn pins the source in its own WriteTo).
func (s *Server) processUDPPacket(ctx context.Context, b []byte, src net.Addr, pc net.PacketConn, replyOOB []byte) {
	// Length gate FIRST: the shared-port demux routes any datagram that
	// structurally matches no other protocol here — including 1-byte
	// datagrams, which a slice into b[:ClientMagicSize] must never see.
	// Mirrors the standalone path's MinDNSPacketSize drop.
	if len(b) < dnscryptcrypto.MinDNSPacketSize {
		return
	}
	// Anonymized DNSCrypt relay target: validated and forwarded wholesale
	// (the relayed payload is opaque — never handed to the handshake or
	// decrypt paths).  Sits after the length gate and before the client
	// magic checks so relay queries cannot collide with either.
	if s.relayHandles(b) {
		s.handleAnonymizedDNS(ctx, b, src, pc, replyOOB)
		return
	}
	if s.relayMode == relayModeRelay {
		// Pure relay (draft-denis-dprive-dnscrypt §10.3): the relay role
		// carries no decrypting duty, so regular DNSCrypt queries are
		// refused outright — dropped, the payload is opaque, and the
		// client retries on its own clock.
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: regular query from %s refused — pure relay listener", src)
		}
		return
	}
	if !s.hasClientMagic(b[:dnscryptcrypto.ClientMagicSize]) && !bytes.Equal(b[:dnscryptcrypto.PQResumeMagicLen], dnscryptcrypto.PQResumeMagic[:]) {
		reply, err := s.handleHandshake(b, true)
		if err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: handshake failed: %v", err)
			}
			return
		}
		// §11.3: over UDP, a certificate response MUST NOT
		// be larger than the request — oversized replies are truncated with
		// TC (the client retries over TCP), never sent oversized.
		reply = fitCertReplyToQuery(reply, len(b))
		if reply == nil {
			return
		}
		if err := writeUDPFromCapture(pc, reply, src, replyOOB); err != nil {
			if log.IsDebug() {
				log.Debugf("DNSCRYPT: UDP write to %s failed: %v", src, err)
			}
		}
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: UDP handshake response sent to %s", src)
		}
		return
	}

	m, q, err := s.decrypt(b)
	if err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: UDP query decrypt failed: %v", err)
		}
		return
	}
	if log.IsDebug() {
		log.Debugf("DNSCRYPT: decrypted UDP query from %s", src)
	}
	// decrypt allocates from pool.DefaultMessage — return it after the
	// response is written (serveDNS/WriteMsg read m until they return;
	// serveDNS's own identity guard already normalises resp == m to nil,
	// so this Put is the single release of the request message).
	defer pool.DefaultMessage.Put(m)

	rw := &udpResponseWriter{
		conn:     pc,
		addr:     src,
		req:      m,
		query:    q,
		encrypt:  s.encrypt,
		replyOOB: replyOOB,
	}
	if err := s.serveDNS(ctx, rw, m, config.ProtoDNSCrypt); err != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: UDP serve failed: %v", err)
		}
	}
}

// handleUDPPacket processes a single UDP datagram (standalone mode).
// replyOOB pins the RFC 2181 §4.1 reply source (captured at read time).
func (s *Server) handleUDPPacket(ctx context.Context, b []byte, addr *net.UDPAddr, udpConn *net.UDPConn, replyOOB []byte) {
	s.processUDPPacket(ctx, b, addr, udpConn, replyOOB)
}

// fitCertReplyToQuery caps a UDP certificate response at the request size
// (§11.3): when the marshalled reply exceeds the request
// it is truncated with TC so the client retries over TCP (§11.3 — a
// resolver SHOULD respond classical-with-TC rather than stay silent); nil is
// returned only when the reply cannot be parsed or truncation cannot shrink
// it below the request — sending nothing beats violating the size bound.
func fitCertReplyToQuery(reply []byte, reqLen int) []byte {
	if len(reply) <= reqLen {
		return reply
	}
	origLen := len(reply)
	truncated := &dns.Msg{}
	// reply is a bare datagram; wrap for Unpack, strip again after.
	truncated.Data = zdnsutil.WithWirePrefix(reply)
	if unpackErr := truncated.Unpack(); unpackErr != nil {
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: dropping unparseable UDP cert response: %v", unpackErr)
		}
		return nil
	}
	dnsutil.Truncate(truncated)
	if packErr := truncated.Pack(); packErr != nil || len(truncated.Data)-dns.MsgPrefixSize > reqLen {
		// Truncation cannot shrink the response to fit the request — send
		// nothing rather than violate the §11.3 anti-amplification guarantee.
		if log.IsDebug() {
			log.Debugf("DNSCRYPT: dropping UDP cert response (%d bytes) for %d-byte request", origLen, reqLen)
		}
		return nil
	}
	return truncated.Data[dns.MsgPrefixSize:]
}

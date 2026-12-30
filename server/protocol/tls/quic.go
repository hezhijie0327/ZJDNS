package tls

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/doq"
	"zjdns/internal/log"
	"zjdns/internal/lrumap"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"github.com/quic-go/quic-go"
	"golang.org/x/sync/errgroup"
)

// doqQUICConfig builds the server-side DoQ quic.Config shared by the
// standalone and shared-port paths — the single implementation so the stream
// bounds and idle handling cannot drift.  idleTimeout is a parameter so the
// tests can shorten the negotiated idle window.
// inboundQUICConfig builds this server's inbound quic.Config (DoQ):
// 0-RTT is rejected when client authentication is armed — 0-RTT application
// data rides the ClientHello, ahead of the certificate flight, and a
// replayed ciphertext (RFC 8446 §8) is indistinguishable from the owner's
// early data, so the only fail-closed policy is to refuse 0-RTT outright
// (RFC 9001 §4.6.2).
func (s *Server) inboundQUICConfig(idleTimeout time.Duration) *quic.Config {
	return doqQUICConfig(idleTimeout, s.cfg.ClientCAFile == "")
}

func doqQUICConfig(idleTimeout time.Duration, allow0RTT bool) *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:        idleTimeout,
		MaxIncomingStreams:    config.DefaultMaxIncomingStreams,
		MaxIncomingUniStreams: config.DefaultQUICMaxIncomingUniStreams,
		Allow0RTT:             allow0RTT,
		EnableDatagrams:       true,
		// No server-side KeepAlivePeriod (RFC 9250 §6): a server PING would
		// keep a silent client alive — the client's ACK resets the idle
		// timer — so a connection that never sends a query pins its
		// quicConnSem admission slot forever.  MaxIdleTimeout owns idle
		// reaping.
		InitialStreamReceiveWindow:     config.DefaultQUICStreamReceiveWindow,
		MaxStreamReceiveWindow:         config.DefaultQUICStreamReceiveWindow,
		InitialConnectionReceiveWindow: config.DefaultQUICConnectionReceiveWindow,
		MaxConnectionReceiveWindow:     config.DefaultQUICConnectionReceiveWindow,
		// Credit is released by the stream handler wrapper after the query
		// (incl. the second-query probe) finishes — open/close churn cannot
		// outrun MaxIncomingStreams (quic-go v0.65).
		RequireStreamCreditRelease: true,
	}
}

func (s *Server) startDOQServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", s.cfg.QUICPort)
	if err != nil {
		return fmt.Errorf("DoQ address resolution: %w", err)
	}

	addrCache := lrumap.New[string, time.Time](config.DefaultQUICAddrCacheSize)

	quicTLSConfig := s.QUICTLSConfig().Clone()
	quicTLSConfig.NextProtos = config.NextProtoDOQ

	quicConfig := s.inboundQUICConfig(config.DefaultQUICServerIdleTimeout)

	for _, addr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return fmt.Errorf("resolve UDP address %s: %w", addr, err)
		}

		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return fmt.Errorf("UDP listen on %s: %w", addr, err)
		}
		s.listenerMu.Lock()
		s.doqConns = append(s.doqConns, conn)
		s.listenerMu.Unlock()

		transport := &quic.Transport{
			Conn:                conn,
			VerifySourceAddress: makeAddrValidator(addrCache),
		}
		s.listenerMu.Lock()
		s.doqTransports = append(s.doqTransports, transport)
		s.listenerMu.Unlock()

		listener, err := transport.ListenEarly(quicTLSConfig, quicConfig)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("DoQ listen on %s: %w", addr, err)
		}
		s.listenerMu.Lock()
		s.doqListeners = append(s.doqListeners, listener)
		s.listenerMu.Unlock()

		capturedDoQ := listener
		s.groups.quic.Go(func() error {
			defer zdnsutil.HandlePanic("DoQ server")
			s.handleDOQConnections(capturedDoQ, addrCache)
			return nil
		})
	}

	log.Infof("TLS: DoQ server started on %v", addrs)
	return nil
}

// handleDOQConnections accepts DoQ connections until shutdown.  addrCache is
// THIS listener's Retry-whitelist cache — the same instance bound to the
// transport's VerifySourceAddress — passed as a parameter because shared-port
// mode runs one handler per UDP dispatch shard and a server field would be
// last-wins across shards (3/4 of clients would Retry forever).
func (s *Server) handleDOQConnections(doqListener *quic.EarlyListener, addrCache *lrumap.Map[string, time.Time]) {
	var acceptStreak zdnsutil.AcceptStreak
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		conn, err := doqListener.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			acceptStreak.Failure("TLS", "DoQ accept", err)
			time.Sleep(config.DefaultAcceptRetryDelay)
			continue
		}
		acceptStreak.Success()

		if conn == nil {
			continue
		}

		if log.IsDebug() {
			log.Debugf("TLS: DoQ connection from %s — cipher=%s, resumed=%v, 0-RTT=%v",
				conn.RemoteAddr(), tls.CipherSuiteName(conn.ConnectionState().TLS.CipherSuite),
				conn.ConnectionState().TLS.DidResume, conn.ConnectionState().Used0RTT)
		}

		// Admission cap: quic.Config only limits streams, not connections.
		select {
		case s.quicConnSem <- struct{}{}:
		default:
			if log.IsDebug() {
				log.Debugf("TLS: DoQ connection limit reached, rejecting %s", conn.RemoteAddr())
			}
			_ = conn.CloseWithError(doq.QUICCodeExcessiveLoad, "connection limit reached")
			continue
		}
		s.groups.quic.Go(func() error {
			defer zdnsutil.HandlePanic("DoQ connection handler")
			defer func() { <-s.quicConnSem }()
			s.handleDOQConnection(conn, addrCache)
			return nil
		})
	}
}

func (s *Server) handleDOQConnection(conn *quic.Conn, addrCache *lrumap.Map[string, time.Time]) {
	if conn == nil {
		return
	}

	// The Retry whitelist only takes addresses whose handshake COMPLETED
	// (RFC 9000 §8.1.1) — EarlyListener.Accept hands over 0-RTT connections
	// before that, so the mark waits here instead of riding the accept.
	go markWhenHandshakeComplete(conn, addrCache)

	// Graceful close: send CONNECTION_CLOSE with NO_ERROR and trust
	// quic-go's internal closing/drain state to finish on its own — the
	// transport owns the conn until the peer ACKs or the drain timer
	// expires, so there is no premature-GC/UAF window.  Waiting for the
	// drain here would pin the quicConnSem admission slot for up to
	// DefaultBackgroundTimeout per vanished client: ~13 silent handshakes/s
	// exhaust the 128-slot cap and lock out every later DoQ/DoH3 client.
	defer func() { _ = conn.CloseWithError(doq.QUICCodeNoError, "") }()

	// Inbound mTLS × 0-RTT (RFC 8446 §4.4.2 ordering × §8 replay, RFC 9001
	// §4.6): 0-RTT application data rides the ClientHello while the client
	// certificate arrives in the client's second flight.  With client
	// authentication armed, no query is served before the handshake
	// completes — a replayed 0-RTT ticket (RFC 8446 §8.1) whose owner never
	// completes the certificate flight never reaches the handler, and the
	// identity below is read from a verified chain.  The wait is bounded by
	// the handshake timeout so a flood of never-completing replays cannot
	// hold the admission slots.
	if s.cfg.ClientCAFile != "" {
		handshakeCtx, cancelHandshake := context.WithTimeout(s.ctx, config.DefaultTLSHandshakeTimeout)
		select {
		case <-conn.HandshakeComplete():
		case <-conn.Context().Done():
			cancelHandshake()
			return
		case <-handshakeCtx.Done():
			cancelHandshake()
			return
		}
		cancelHandshake()
	}

	// Per-connection state: ConnectionState() and RemoteAddr are stable
	// after the handshake — compute once instead of per stream/query.
	clientIP := zdnsutil.ClientIPFromAddr(conn.RemoteAddr())
	// Client-name credential, strongest first: "{name}.{domain}" SAN or CN
	// of the verified mTLS client certificate ("" without mTLS), then the
	// "{name}.{domain}" SNI form ("" when absent).
	var clientName string
	if cs := conn.ConnectionState(); len(cs.TLS.PeerCertificates) > 0 {
		leaf := cs.TLS.PeerCertificates[0]
		clientName = zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, s.cfg.Domain)
	}
	if clientName == "" {
		clientName = zdnsutil.ClientNameFromSNI(conn.ConnectionState().TLS.ServerName, s.cfg.Domain)
	}
	used0RTT := conn.ConnectionState().Used0RTT

	streamGroup := &errgroup.Group{}
	streamGroup.SetLimit(config.DefaultMaxConcurrentStreams)

	for {
		select {
		case <-s.ctx.Done():
			_ = streamGroup.Wait() // _ = error: barrier only — per-stream errors were handled by their handlers
			return
		case <-conn.Context().Done():
			_ = streamGroup.Wait() // _ = error: barrier only — per-stream errors were handled by their handlers
			return
		default:
		}

		stream, err := conn.AcceptStream(s.ctx)
		if err != nil {
			_ = streamGroup.Wait() // _ = error: barrier only — per-stream errors were handled by their handlers
			return
		}

		if stream == nil {
			continue
		}

		streamGroup.Go(func() error {
			defer zdnsutil.HandlePanic("DoQ stream handler")
			defer func() { _ = stream.Close() }()
			// RequireStreamCreditRelease: hold the stream slot until this
			// handler (query + second-query probe) is done.
			defer stream.ReleaseStreamCredit()
			s.handleDOQStream(stream, conn, clientIP, clientName, used0RTT)
			return nil
		})
	}
}

func (s *Server) handleDOQStream(stream *quic.Stream, conn *quic.Conn, clientIP net.IP, clientName string, used0RTT bool) {
	if stream == nil {
		return
	}
	defer zdnsutil.HandlePanic("DoQ stream handler")

	// RFC 9250 §4.3.1 cancellation signal: quic-go cancels the stream's
	// send-side context as soon as the peer stops reading (STOP_SENDING) or
	// the stream dies — the client cancelling an outstanding transaction.
	// Checked before serving and before the response write below, and the
	// stream context is passed to the handler chain (RequestMeta.Ctx), so an
	// in-flight upstream resolution is cancelled outright — the write-skip
	// below is the belt-and-braces guard for the window between resolution
	// finishing and the write.
	streamCtx := stream.Context()

	buf := pool.DefaultBuffer.Get()
	defer pool.DefaultBuffer.Put(buf)

	// Avoid blocking indefinitely during shutdown: derive a per-stream
	// context from the QUIC connection and check it before each read.
	select {
	case <-conn.Context().Done():
		return
	default:
	}

	_ = stream.SetReadDeadline(time.Now().Add(config.DefaultTCPPoolIdleTimeout))
	_, err := io.ReadFull(stream, buf[:zdnsutil.DNSFramePrefixLen])
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			if log.IsDebug() {
				log.Debugf("TLS: DoQ stream failed: truncated STREAM FIN from %s", conn.RemoteAddr())
			}
		}
		return
	}

	msgLen := binary.BigEndian.Uint16(buf[:zdnsutil.DNSFramePrefixLen])
	// The frame length is a uint16 and dns.MaxMsgSize == MaxUint16, so no
	// "too large" case is expressible — zero is the only impossible value.
	if msgLen == 0 {
		_ = conn.CloseWithError(doq.QUICCodeProtocolError, "zero-length DNS message")
		return
	}

	// The frame (length prefix + body) is assembled in one buffer so the
	// delivered req.Data is fork-style: prefix + message, what Unpack wants.
	var frame []byte
	if int(msgLen)+zdnsutil.DNSFramePrefixLen <= len(buf) {
		frame = buf[:zdnsutil.DNSFramePrefixLen+int(msgLen)]
	} else {
		frame = make([]byte, zdnsutil.DNSFramePrefixLen+int(msgLen))
		copy(frame, buf[:zdnsutil.DNSFramePrefixLen])
	}

	_ = stream.SetReadDeadline(time.Now().Add(config.DefaultTCPPoolIdleTimeout))
	_, err = io.ReadFull(stream, frame[zdnsutil.DNSFramePrefixLen:])
	if err != nil {
		return
	}

	req := pool.DefaultMessage.Get()
	req.Data = frame
	if err := req.Unpack(); err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: DoQ unpack from %s failed: %v", conn.RemoteAddr(), err)
		}
		_ = conn.CloseWithError(doq.QUICCodeProtocolError, "invalid DNS message")
		pool.DefaultMessage.Put(req)
		return
	}

	// RFC 9250 §4.2.1: the DNS Message ID MUST be zero on DoQ; a non-zero
	// ID is a protocol error and §4.3.3 says to abort the connection with
	// DOQ_PROTOCOL_ERROR (the client side of this transport already
	// enforces the mirror rule on responses).
	if req.ID != 0 {
		if log.IsDebug() {
			log.Debugf("TLS: DoQ non-zero message ID %d from %s — aborting per RFC 9250 §4.2.1/§4.3.3", req.ID, conn.RemoteAddr())
		}
		_ = conn.CloseWithError(doq.QUICCodeProtocolError, "non-zero DNS message ID")
		pool.DefaultMessage.Put(req)
		return
	}

	// RFC 9250 §5.5.2 forbids SENDING the edns-tcp-keepalive option and
	// §4.3.3 lists receiving it among the fatal errors — the connection
	// SHOULD be forcibly aborted with DOQ_PROTOCOL_ERROR (§4.3.3's only
	// alternative, silent abandon, hides the offender).  QUIC idle timeouts
	// make the option meaningless and stopping is cheap for clients.
	if edns.QueryTCPKeepalive(req) {
		if log.IsDebug() {
			log.Debugf("TLS: DoQ query carries edns-tcp-keepalive from %s — aborting per RFC 9250 §5.5.2", conn.RemoteAddr())
		}
		_ = conn.CloseWithError(doq.QUICCodeProtocolError, "edns-tcp-keepalive in DoQ query")
		pool.DefaultMessage.Put(req)
		return
	}

	// RFC 9250 §4.5: QUERY and NOTIFY are replayable and MAY be carried in
	// 0-RTT; other opcodes must not. For non-replayable transactions the
	// server must either queue the query until the handshake completes or
	// reply REFUSED with EDE "Too Early" — a stream reset is neither.  The
	// REFUSED carries EDE info-code 26 "Too Early" (RFC 8914) in the OPT;
	// DoQ mandates EDNS on every query, so the OPT is legal here (RFC 9250
	// §4.5 permits EDNS-bearing responses).
	if used0RTT && req.Opcode != dns.OpcodeQuery && req.Opcode != dns.OpcodeNotify {
		refused := zdnsutil.SetReply(&dns.Msg{}, req)
		refused.Rcode = dns.RcodeRefused
		refused.Pseudo = append(refused.Pseudo, &dns.EDE{InfoCode: dns.ExtendedErrorTooEarly})
		if err := s.respondQUIC(stream, refused); err != nil {
			if log.IsDebug() {
				log.Debugf("TLS: DoQ 0-RTT REFUSED send failed: %v", err)
			}
		}
		pool.DefaultMessage.Put(req)
		return
	}

	// RFC 9250 §4.3.1: abort on client STOP_SENDING / RESET_STREAM — a
	// transaction abandoned before serving must not be processed ("servers
	// SHOULD NOT continue processing a DNS transaction").  The pooled
	// request must be returned before the early exit.
	select {
	case <-conn.Context().Done():
		pool.DefaultMessage.Put(req)
		return
	case <-streamCtx.Done():
		if log.IsDebug() {
			log.Debugf("TLS: DoQ client cancelled the stream before serving — abandoning the query per RFC 9250 §4.3.1 (client=%s)", conn.RemoteAddr())
		}
		// §4.3.1: the server MUST issue a RESET_STREAM to mark the
		// transaction abandoned — DOQ_REQUEST_CANCELLED.
		stream.CancelWrite(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))
		pool.DefaultMessage.Put(req)
		return
	default:
	}
	response := s.handler.ServeDNS(req, &edns.RequestMeta{ClientIP: clientIP, ClientName: clientName, IsSecure: true, Protocol: config.ProtoQUIC, Ctx: streamCtx})
	if response == req { //nolint:revive // identity guard: ServeDNS must never return the request
		response = nil
	}

	// RFC 9250 §4.3.1: a cancellation that arrived mid-resolution abandons
	// the transaction — skip the response write entirely (no write to a
	// reset stream) and signal the abandonment with DOQ_REQUEST_CANCELLED.
	select {
	case <-streamCtx.Done():
		if log.IsDebug() {
			log.Debugf("TLS: DoQ client cancelled the stream mid-resolution — discarding the response per RFC 9250 §4.3.1 (client=%s)", conn.RemoteAddr())
		}
		stream.CancelWrite(quic.StreamErrorCode(doq.QUICCodeRequestCancelled))
		// Pool returns mirror the normal path's guards below.
		if response != nil {
			pool.DefaultMessage.Put(response)
		}
		pool.DefaultMessage.Put(req)
		return
	default:
	}

	if err := s.respondQUIC(stream, response); err != nil {
		if log.IsDebug() {
			log.Debugf("TLS: DoQ response failed: %v", err)
		}
	}
	// Return req to the pool AFTER responding: respondQUIC packs the
	// response, and pool.Put zeroes the message struct.  An identity
	// response (handler returned req itself) was nil-ed above, so req is
	// packed while intact and the same pointer is never returned twice.
	if response != nil {
		pool.DefaultMessage.Put(response)
	}
	pool.DefaultMessage.Put(req)

	// RFC 9250 §4.3.3: more than one query on a stream is a protocol error
	// (SHOULD abort with DOQ_PROTOCOL_ERROR).  A well-behaved client FINs
	// the stream after the response — a short read deadline distinguishes
	// FIN/EOF/timeout (normal) from a second query (abort).
	_ = stream.SetReadDeadline(time.Now().Add(config.DefaultQUICSecondQueryProbeTimeout))
	var probe [1]byte
	if n, err := stream.Read(probe[:]); err == nil && n > 0 {
		if log.IsDebug() {
			log.Debugf("TLS: DoQ stream failed: multiple queries on one stream from %s", conn.RemoteAddr())
		}
		_ = conn.CloseWithError(doq.QUICCodeProtocolError, "multiple queries on one stream")
	}
}

func (s *Server) respondQUIC(stream *quic.Stream, response *dns.Msg) error {
	if response == nil {
		// RFC 9250 §4.3.2: signal transaction error via RESET_STREAM.
		stream.CancelWrite(quic.StreamErrorCode(doq.QUICCodeInternalError))
		return errors.New("response is nil")
	}

	// The fork-style Msg.Data — 2-byte length prefix + message — is exactly
	// the RFC 9250 frame; write the packed bytes as-is.
	respBuf := response.Data
	if len(respBuf) == 0 {
		// Pre-packed cache-hit wires are served verbatim — Pack would
		// re-serialize the nil RR sections into a header-only wire.
		err := response.Pack()
		if err != nil {
			return fmt.Errorf("pack response: %w", err)
		}
		respBuf = response.Data
	}

	// RFC 9250 §4.3.2: oversized response → abandon the transaction with
	// RESET_STREAM / DOQ_INTERNAL_ERROR — without the reset the client only
	// sees a bare FIN (the handler's deferred stream.Close) and cannot
	// distinguish an internal error from a truncated response.
	if len(respBuf)-dns.MsgPrefixSize > 65535 {
		stream.CancelWrite(quic.StreamErrorCode(doq.QUICCodeInternalError))
		return fmt.Errorf("response too large for DoQ: %d bytes (max 65535)", len(respBuf)-dns.MsgPrefixSize)
	}

	// Bound the write: a client that stops reading would otherwise pin this
	// stream handler (and its RequireStreamCreditRelease slot) indefinitely
	// on a keep-alive connection.
	_ = stream.SetWriteDeadline(time.Now().Add(config.DefaultDNSQueryTimeout)) // _ = error: best-effort bound; a failed set only lengthens the write
	n, err := stream.Write(respBuf)
	_ = stream.SetWriteDeadline(time.Time{}) // _ = error: clear best-effort — the stream closes right after
	if err != nil {
		return fmt.Errorf("stream write: %w", err)
	}
	if n != len(respBuf) {
		return fmt.Errorf("write length mismatch: %d != %d", n, len(respBuf))
	}

	return nil
}

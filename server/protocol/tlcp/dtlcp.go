package tlcp

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/internal/pool"
	"zjdns/server/protocol/shared"

	"codeberg.org/miekg/dns"
	"gitee.com/Trisia/gotlcp/dtlcp"
)

// dtlcpAddrKey is an allocation-free map key for UDP client addresses —
// fixed-size arrays are comparable, unlike net.UDPAddr's IP slice.  The
// former src.String() key allocated on every dispatched datagram.  Mirrors
// shared.addrKey.
type dtlcpAddrKey struct {
	ip   [16]byte
	port uint16
	// zone is the IPv6 zone index — link-local peers on different
	// interfaces (fe80::1%eth0 vs fe80::1%eth1) are distinct dispatch
	// identities; one key for both would cross-deliver datagrams.
	zone string
}

// dtlcpListener implements net.Listener over UDP.  The accept loop reads
// every datagram from the shared socket and dispatches it to the owning
// client's queue — one demuxPacketConn per remote address.  This isolates
// each connection's reads (gotlcp connections would otherwise steal each
// other's datagrams from the shared socket), so multiple clients can
// handshake and query concurrently.
type dtlcpListener struct {
	udpConn *net.UDPConn
	cfg     *dtlcp.Config
	mu      sync.Mutex
	conns   map[dtlcpAddrKey]*shared.DemuxPacketConn
	// admitSem bounds concurrent client goroutines launched from the accept
	// loop (capacity aligned with the serverGroup limit).  Try-acquire,
	// never blocking — mirrors the shared-port udpRuntime.admit drop
	// semantics: a blocking errgroup.Go would freeze datagram dispatch for
	// a full handshake-timeout window per spoofed-source flood wave.
	admitSem chan struct{}
	closed   atomic.Bool
}

// dtlcpAdmitDrops counts datagrams dropped at the dedicated-port DTLCP
// admission gate.  A drop costs the client a retransmission round, so the
// count is the port's flood-health signal.
var dtlcpAdmitDrops atomic.Uint64

func newDTLCPListener(udpConn *net.UDPConn, cfg *dtlcp.Config) *dtlcpListener {
	return &dtlcpListener{
		udpConn:  udpConn,
		cfg:      cfg,
		conns:    make(map[dtlcpAddrKey]*shared.DemuxPacketConn),
		admitSem: make(chan struct{}, config.DefaultServerGoroutineLimit),
	}
}

// tryAdmit reserves a client slot without blocking; false means the
// dedicated port is at its admission cap and the datagram is dropped (the
// client retransmits — UDP semantics, DTLCP re-sends handshake flights).
func (l *dtlcpListener) tryAdmit() bool {
	select {
	case l.admitSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// release frees a slot reserved by tryAdmit (run when the client handler
// exits).
func (l *dtlcpListener) release() { <-l.admitSem }

// noteDTLCPAdmissionDrop records an admission-gate drop with a sampled
// warn — an attacker-rate flood must not turn this into a
// log-amplification vector (mirrors shared.noteDispatchDrop).
func noteDTLCPAdmissionDrop() {
	if n := dtlcpAdmitDrops.Add(1); n%1024 == 1 {
		log.Warnf("TLCP: DTLCP admission gate full, dropped datagram [%dth drop] — client will retransmit", n)
	}
}

// newDTLCPAddrKey normalises an IPv4 address into its v4-mapped v6 form and
// carries the IPv6 zone, so the same peer always produces the same key.
func newDTLCPAddrKey(a *net.UDPAddr) dtlcpAddrKey {
	var k dtlcpAddrKey
	k.port = uint16(a.Port) //nolint:gosec // G115: UDP port always fits uint16
	if len(a.IP) == 4 {
		copy(k.ip[12:], a.IP)
	} else {
		copy(k.ip[:], a.IP)
	}
	k.zone = a.Zone
	return k
}

func (d *dtlcpListener) Addr() net.Addr {
	return d.udpConn.LocalAddr()
}

// startDTLCPServer binds UDP sockets and starts DTLCP listeners for
// DNS-over-DTLCP (GM/T 0128-2023).  The DNS payload uses the DTLS-DNS framing
// rule (RFC 8094 §3.3): the query may be a bare DNS message or carry the
// RFC 1035 §4.2.2 2-byte big-endian length prefix, and the reply mirrors the
// form the query used.
//
// dtlcp.Listen is not used because it calls net.Listen which does not support
// "udp" in Go.  Instead we create a UDP socket directly and implement a
// custom listener that demultiplexes datagrams per client (see dtlcpListener).
func (s *Server) startDTLCPServer() error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", s.dtlcpPort)
	if err != nil {
		return err
	}

	for _, addr := range addrs {
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return err
		}

		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return err
		}

		listener := newDTLCPListener(udpConn, s.dtlcpConfig)
		s.listenerMu.Lock()
		s.dtlcpListeners = append(s.dtlcpListeners, listener)
		s.listenerMu.Unlock()
		s.serverGroup.Go(func() error {
			defer zdnsutil.HandlePanic("DTLCP server")
			s.handleDTLCPConnections(listener)
			return nil
		})
	}
	log.Infof("TLCP: DTLCP server started on %v", addrs)
	return nil
}

// handleDTLCPConnections is the accept loop: read datagrams from the shared
// socket, hand each to its client's queue, and start a goroutine for new
// clients (handshake + query serving).  Never blocks on a connection.
func (s *Server) handleDTLCPConnections(l *dtlcpListener) {
	defer zdnsutil.HandlePanic("TLCP DTLCP accept loop")

	// Read bound: PacketBufPool buffers are SecureBufferSize-backed — the
	// dispatcher must accept any record the client can send (RFC 8094
	// framing allows 65535; DTLS reads 8192) — a 1232-byte buffer silently
	// drops larger DTLCP datagrams at the socket read.
	var acceptStreak zdnsutil.AcceptStreak
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		pb := shared.PacketBufPool.Get().(*[]byte)
		n, src, err := l.udpConn.ReadFromUDP(*pb)
		if err != nil {
			shared.PacketBufPool.Put(pb)
			select {
			case <-s.ctx.Done():
				return
			default:
			}
			// A closed socket or any other permanent error ends the loop —
			// retrying it spun at DefaultAcceptRetryDelay until ctx cancel,
			// unlike every sibling datagram loop's ReadStop discipline.
			if !zdnsutil.IsTemporaryError(err) {
				zdnsutil.ReadStop("TLCP", "DTLCP accept", err)
				return
			}
			backoff := config.DefaultAcceptRetryDelay
			acceptStreak.Failure("TLCP", "DTLCP accept", err)
			timer := time.NewTimer(backoff)
			select {
			case <-timer.C:
			case <-s.ctx.Done():
				timer.Stop()
				return
			}
			continue
		}
		acceptStreak.Success()

		key := newDTLCPAddrKey(src)
		l.mu.Lock()
		dc, ok := l.conns[key]
		if !ok {
			if !l.tryAdmit() {
				// Admission cap reached — spoofed-source flood bound; drop
				// like a full queue (the client retransmits), mirroring the
				// shared-port dispatch's rt.admit() gate.
				l.mu.Unlock()
				shared.PacketBufPool.Put(pb)
				noteDTLCPAdmissionDrop()
				continue
			}
			dc = &shared.DemuxPacketConn{
				Shared: l.udpConn,
				Remote: src,
				Ch:     make(chan shared.DemuxPacket, shared.DemuxDispatchQueueDepth),
			}
			l.conns[key] = dc
			l.mu.Unlock()
			// The connection goroutine runs under the server group so
			// Shutdown waits for it; listener Close closes the demux
			// queue, which unblocks its reads.  Launched OUTSIDE l.mu:
			// errgroup.Go blocks when the concurrency limit is saturated,
			// and holding the lock there would freeze datagram dispatch
			// for all clients and block Close()/Shutdown.  The try-acquire
			// gate above keeps that block from ever engaging on new-client
			// floods (admitSem capacity == the group limit).
			s.serverGroup.Go(func() error {
				defer zdnsutil.HandlePanic("DTLCP client connection")
				defer l.release()
				s.serveDTLCPClient(l.cfg, dc, src, func() {
					l.mu.Lock()
					delete(l.conns, key)
					l.mu.Unlock()
				})
				return nil
			})
		} else {
			l.mu.Unlock()
		}

		// Queue the datagram.  A full queue means the client is flooding —
		// drop it (UDP semantics; DTLCP retransmits handshake flights).
		// Guarded send: the client goroutine's deferred dc.Close() can race
		// this enqueue (handshake failure, idle timeout, Shutdown) — a bare
		// channel send here races the deferred Close and panics the accept
		// loop.
		if !dc.Send(shared.DemuxPacket{Data: (*pb)[:n], Addr: src}) {
			shared.PacketBufPool.Put(pb)
		}
	}
}

// ServeDTLCPClient completes the DTLCP handshake and serves queries on one
// client connection (exported for shared-port Manager).
func (s *Server) ServeDTLCPClient(pc net.PacketConn, src *net.UDPAddr, cleanup func()) {
	dc, ok := pc.(*shared.DemuxPacketConn)
	if !ok {
		// Exported API guard: a foreign PacketConn cannot be served (the
		// dispatch path depends on the demux queue semantics) — close it
		// instead of panicking the client goroutine.
		log.Warnf("TLCP: ServeDTLCPClient received a non-demux conn %T — closing", pc)
		_ = pc.Close()
		return
	}
	s.serveDTLCPClient(s.dtlcpConfig, dc, src, cleanup)
}

// serveDTLCPClient completes the DTLCP handshake and serves queries on one
// client connection.  The cleanup function is called on exit to remove the
// client from the dispatch map (varies between standalone and shared mode).
func (s *Server) serveDTLCPClient(cfg *dtlcp.Config, dc *shared.DemuxPacketConn, src *net.UDPAddr, cleanup func()) {
	defer func() {
		_ = dc.Close()
		if cleanup != nil {
			cleanup()
		}
	}()

	// Bound the handshake: a client that sends one datagram then goes
	// silent must not pin a goroutine (or its queue) forever.
	handshakeCtx, cancel := context.WithTimeout(s.ctx, config.DefaultDTLSIdleTimeout)
	defer cancel()

	conn := dtlcp.Server(dc, src, cfg)
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		if log.IsDebug() {
			log.Debugf("TLCP: DTLCP handshake from %s failed: %v", src, err)
		}
		return
	}
	if log.IsDebug() {
		log.Debugf("TLCP: DTLCP handshake from client — version=0x%x, cipher=%s",
			conn.ConnectionState().Version, dtlcp.CipherSuiteName(conn.ConnectionState().CipherSuite))
	}

	// Client-name credential, strongest first: the verified mTLS client
	// certificate ("" without mTLS), then the "{name}.{domain}" SNI form.
	defer zdnsutil.CloseWithLog(conn, "TLCP DTLCP connection", "TLCP")
	dtlcpName := ""
	if cs := conn.ConnectionState(); len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		dtlcpName = zdnsutil.ClientNameFromCert(leaf.DNSNames, leaf.Subject.CommonName, s.domain)
	}
	if dtlcpName == "" {
		dtlcpName = zdnsutil.ClientNameFromSNI(conn.ConnectionState().ServerName, s.domain)
	}
	shared.ServeDatagrams(conn, s.handler, &shared.DatagramConfig{
		Prefix: "TLCP",
		Name:   "DTLCP",
		Meta: &edns.RequestMeta{
			ClientName: dtlcpName,
			IsSecure:   true,
			Protocol:   config.ProtoDTLCP,
		},
		IdleTimeout: config.DefaultDTLSIdleTimeout,
		Write:       s.sendDTLCPResponse,
	})
}

// sendDTLCPResponse writes a DTLCP response in the framing the query used:
// RFC 1035 §4.2.2 length-prefixed, or bare when the query was bare (the
// RFC 8094 §3.3 mirror rule).  Returns true to continue the connection
// loop, false to close the connection.  The response is always returned to
// the pool (defer-protected).
func (s *Server) sendDTLCPResponse(conn net.Conn, response *dns.Msg, framed bool) bool {
	// The per-connection loop only refreshes the READ deadline; the write
	// deadline was set once at accept time and would expire mid-conversation
	// for any connection alive longer than the idle timeout. Refresh it per
	// response.
	if err := conn.SetWriteDeadline(time.Now().Add(config.DefaultDTLSIdleTimeout)); err != nil {
		if log.IsDebug() {
			log.Debugf("TLCP: DTLCP SetWriteDeadline failed: %v", err)
		}
		return false
	}
	if response == nil {
		return true
	}
	defer pool.DefaultMessage.Put(response)

	safeMax := config.DefaultPMTU - config.DTLSDNSOverhead - zdnsutil.DNSFramePrefixLen
	if framed {
		return zdnsutil.WriteDTLSFrame(conn, response, safeMax, config.MaxDNSMessageSize, "TLCP: DTLCP")
	}
	return shared.WriteBareDTLSFrame(conn, response, safeMax, config.MaxDNSMessageSize, "TLCP: DTLCP")
}

// Close shuts down the listener: close every client queue (unblocking
// connection goroutines) and the shared socket.
func (l *dtlcpListener) Close() error {
	l.mu.Lock()
	if l.closed.Load() {
		l.mu.Unlock()
		return nil
	}
	l.closed.Store(true)
	conns := make([]*shared.DemuxPacketConn, 0, len(l.conns))
	for _, dc := range l.conns {
		conns = append(conns, dc)
	}
	l.mu.Unlock()

	for _, dc := range conns {
		_ = dc.Close()
	}
	return l.udpConn.Close()
}

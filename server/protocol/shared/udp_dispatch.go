// The shared-UDP runtime: per-group listener startup, the demultiplex
// dispatch loop (protocol sniffing: DTLS/DTLCP/DNSCrypt/QUIC/HTTP3), and
// idle client reaping.

package shared

import (
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"zjdns/config"
	"zjdns/internal/demux"
	"zjdns/internal/log"

	zdnsutil "zjdns/internal/dnsutil"
)

// dispatchDrops counts datagrams dropped by full per-client queues on the
// shared-UDP dispatch path.  A drop costs the client a retransmission round
// (DNSCrypt: ~1s; QUIC: its own RTT-based loss recovery), so the count is
// the shared-port health signal.
var dispatchDrops atomic.Uint64

func (m *Mux) startUDPGroup(g *UDPGroup) error {
	addrs, err := zdnsutil.ResolveBindAddrs("udp", g.Port)
	if err != nil {
		return err
	}

	// Dispatch sharding: N sockets on the same port (SO_REUSEPORT), the
	// kernel hashing each flow to one shard — per-client affinity holds,
	// the single-goroutine read loop parallelises.  The per-client
	// admission semaphore is SHARED so the global flood bound survives the
	// fan-out; per-protocol demux state (QUIC transports, DTLS listener,
	// DNSCrypt/DTLCP client maps, classification map) is per shard, which
	// is sound because a flow's whole lifetime lands on one shard.
	shards := 1
	if ReusePortSupported() {
		shards = config.DefaultUDPDispatchShards
	}
	clientSem := make(chan struct{}, config.DefaultServerGoroutineLimit)

	for _, addr := range addrs {
		for shard := 0; shard < shards; shard++ {
			var lc net.ListenConfig
			if control := UDPListenControl(shards > 1); control != nil {
				lc = net.ListenConfig{Control: control}
			}
			pc, err := lc.ListenPacket(m.groupCtx, "udp", addr)
			if err != nil {
				return err
			}
			conn := pc.(*net.UDPConn)

			rt := &udpRuntime{
				cfg:  g,
				conn: conn,
			}

			// RFC 2181 §4.1 destination capture: the dispatch loop reads
			// with pktinfo and threads the reply-source control message
			// onto every DNS-replying path (DNSCrypt, DTLCP, DTLS).  QUIC
			// is excluded — it addresses by connection ID, not IP source.
			capture, err := NewUDPCapture(conn)
			if err != nil {
				log.Infof("SHARED: UDP destination capture unavailable on %s: %v — replies use the kernel-selected source (RFC 2181 §4.1 degraded)", conn.LocalAddr(), err)
				capture = nil
			}
			rt.capture = capture

			if g.DTLSHandler != nil || g.ServeDTLCP != nil {
				rt.dtlsPL = newDTLSPacketListener(conn, rt.admit, rt.release)
			}

			if g.ServeDNSCrypt != nil {
				rt.dcState = &sharedDNSCryptClient{
					conns: make(map[addrKey]*DemuxPacketConn),
				}
			}

			if g.ServeDTLCP != nil {
				rt.dtlcpState = &sharedDTLSClient{
					conns: make(map[addrKey]*DemuxPacketConn),
				}
			}

			// Flood bound for per-client handler goroutines — shared
			// across shards.
			rt.clientSem = clientSem

			if g.DOQHandler != nil {
				rt.quicPC = newQUICPacketConn(conn)

				capturedQUIC := rt.quicPC
				capturedHandler := g.DOQHandler
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoQ server")
					if err := capturedHandler(capturedQUIC); err != nil {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("TLS: shared-port DoQ failed: %v", err)
					}
					return nil
				})
			}

			if g.HTTP3Handler != nil {
				rt.h3PC = newQUICPacketConn(conn)

				capturedH3 := rt.h3PC
				capturedHandler := g.HTTP3Handler
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DoH3 server")
					if err := capturedHandler(capturedH3); err != nil {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("TLS: shared-port DoH3 failed: %v", err)
					}
					return nil
				})
			}

			if g.DTLSHandler != nil {
				capturedDTLS := rt.dtlsPL
				capturedHandler := g.DTLSHandler
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DTLS server")
					if err := capturedHandler(capturedDTLS); err != nil {
						if m.host.Ctx().Err() != nil {
							return nil
						}
						log.Warnf("TLS: shared-port DTLS failed: %v", err)
					}
					return nil
				})
			}

			m.mu.Lock()
			m.udpRuntimes = append(m.udpRuntimes, rt)
			m.mu.Unlock()

			capturedRT := rt
			m.host.Go(func() error {
				defer zdnsutil.HandlePanic("Shared UDP dispatch")
				m.udpDispatchLoop(capturedRT)
				return nil
			})
		}
	}

	// Build a log label reflecting the active protocol combination.
	protos := "no protocols configured"
	var parts []string
	if g.DOQHandler != nil {
		parts = append(parts, "DoQ")
	}
	if g.HTTP3Handler != nil {
		parts = append(parts, "DoH3")
	}
	if g.DTLSHandler != nil {
		parts = append(parts, "DTLS")
	}
	if g.ServeDTLCP != nil {
		parts = append(parts, "DTLCP")
	}
	if g.ServeDNSCrypt != nil {
		parts = append(parts, "DNSCrypt")
	}
	if len(parts) > 0 {
		protos = strings.Join(parts, ", ")
	}
	log.Infof("SHARED: %s server started on %v", protos, addrs)
	return nil
}

// udpDispatchLoop reads datagrams from the shared UDP socket,
// detects DNSCrypt vs QUIC vs DTLS vs DTLCP from the first datagram of
// each client, and routes subsequent datagrams accordingly.
// DNSCrypt classification (via ClassifyDNSCrypt callback) runs before
// QUIC/DTLS/DTLCP detection because DNSCrypt client magic may collide
// with those protocols' byte ranges.
//
// Per-packet allocation-free: the read buffer is pooled (PacketBufPool),
// the map key is a value-type addrKey (no src.String()), and the pooled
// buffer is passed through channels — consumers copy out and return it.
func (m *Mux) udpDispatchLoop(rt *udpRuntime) {
	g := rt.cfg
	udpConn := rt.conn
	capture := rt.capture
	dtlsPL := rt.dtlsPL
	quicPC := rt.quicPC
	h3PC := rt.h3PC
	dnscryptState := rt.dcState
	dtlcpState := rt.dtlcpState

	peerProto := make(map[addrKey]string)
	var peerMu sync.RWMutex

	// Reads land directly in the pooled datagram buffer (no per-datagram
	// copy) on the single most contended loop in shared-port mode.
	// Read bound: 8 KiB (pool.SecureBufferSize).  Go's ReadFromUDP
	// silently truncates larger datagrams; QUIC initial packets are ≤1280
	// by design and DNSCrypt frames are capped at 4096, so this bound is
	// safe for every multiplexed protocol (standalone DoQ/DoH3 listeners,
	// where quic-go reads the raw socket itself, are unaffected).
	// On a read error the buffer returns to the pool below.

	var pktCount uint32
	var lastReap time.Time

	// Exit sweep: closing every per-client conn unblocks the parked client
	// goroutines (DNSCrypt drain `<-Ch`, DTLCP handshake reads) — without
	// this they leak past Shutdown and stall the server's background group
	// wait for its full timeout.
	defer reapIdleUDPClients(dtlcpState, dnscryptState, dtlsPL, math.MaxInt64)

	for {
		select {
		case <-m.groupCtx.Done():
			return
		default:
		}

		pb := PacketBufPool.Get().(*[]byte)
		var n int
		var src *net.UDPAddr
		var recvOOB []byte
		var oobBuf *[]byte
		var err error
		if capture != nil {
			n, src, recvOOB, oobBuf, err = capture.ReadFrom(*pb)
		} else {
			n, src, err = udpConn.ReadFromUDP(*pb)
		}
		if err != nil {
			ReleaseOOB(oobBuf)
			PacketBufPool.Put(pb)
			select {
			case <-m.groupCtx.Done():
				return
			default:
			}
			if zdnsutil.IsTemporaryError(err) {
				// Transient: a Debug line and a short pause, so an error
				// that never clears cannot spin the shard.
				zdnsutil.ReadRetry(m.groupCtx, "SHARED", "shared-UDP read", err)
				continue
			}
			zdnsutil.ReadStop("SHARED", "shared-UDP read", err)
			return
		}
		// The reply-source control message is marshalled once here and
		// travels immutably with the datagram (one small allocation per
		// captured datagram; nil where no pktinfo was delivered).
		replyOOB := SourceReplyOOB(recvOOB)
		ReleaseOOB(oobBuf)

		// Amortised idle-client reaping: per-client conns whose peer went
		// silent are closed and forgotten, bounding the maps under NAT
		// churn and spoofed-source floods.  Runs inline in the dispatch
		// loop — the ONLY sender to the per-client channels — so closing
		// under the map lock cannot race a concurrent dispatch.
		pktCount++
		if pktCount%reapCheckEveryPackets == 0 {
			// Classification-map bound: checked every gate regardless of the
			// reap clock — under a spoofed-source flood the map can exceed
			// peerProtoMax within a single 30s reap window.
			peerMu.Lock()
			if len(peerProto) >= peerProtoMax {
				peerProto = make(map[addrKey]string, peerProtoMax)
			}
			peerMu.Unlock()
			if now := time.Now(); now.Sub(lastReap) >= clientIdleTimeout/2 {
				lastReap = now
				cutoff := now.Unix() - int64(clientIdleTimeout/time.Second)
				reapIdleUDPClients(dtlcpState, dnscryptState, dtlsPL, cutoff)
			}
		}

		key := makeAddrKey(src)

		peerMu.RLock()
		proto, known := peerProto[key]
		peerMu.RUnlock()

		if !known {
			// 1. DNSCrypt encrypted query detection (priority — client_magic
			//    may collide with QUIC/DTLS byte ranges).
			if g.ClassifyDNSCrypt != nil {
				proto = g.ClassifyDNSCrypt((*pb)[:n])
			}
			// 2. Standard QUIC/DTLS/DTLCP detection.
			if proto == "" {
				proto = demux.DetectUDPProtocol((*pb)[:n])
			}
			// 3. DNSCrypt cert handshake fallback: the cert fetch is a
			//    plain DNS TXT query (no client_magic), so it does not match
			//    steps 1–2.  Route to DNSCrypt when configured — it handles
			//    both cert handshakes and encrypted queries.
			if proto == "" && g.ServeDNSCrypt != nil {
				proto = demux.ProtoDNSCrypt
			}
			if proto == "" {
				PacketBufPool.Put(pb)
				continue
			}
			peerMu.Lock()
			peerProto[key] = proto
			peerMu.Unlock()
		}

		switch proto {
		case demux.ProtoQUIC:
			// Route to DoQ handler if available; otherwise fall back
			// to HTTP3 handler (both use QUIC and are indistinguishable
			// at the byte level — port assignment determines the protocol).
			switch {
			case quicPC != nil:
				quicPC.dispatch(src, pb, n)
			case h3PC != nil:
				h3PC.dispatch(src, pb, n)
			default:
				PacketBufPool.Put(pb)
			}

		case demux.ProtoDTLS:
			if g.DTLSHandler != nil {
				dtlsPL.dispatch(src, pb, n, replyOOB)
			} else {
				PacketBufPool.Put(pb)
			}

		case demux.ProtoDTLCP:
			if g.ServeDTLCP == nil {
				PacketBufPool.Put(pb)
				continue
			}
			dtlcpState.mu.Lock()
			dc, ok := dtlcpState.conns[key]
			if !ok {
				if !rt.admit() {
					// Per-client cap reached — spoofed-source flood bound;
					// drop like a full queue, the client retransmits.
					dtlcpState.mu.Unlock()
					PacketBufPool.Put(pb)
					continue
				}
				dc = &DemuxPacketConn{
					Shared: udpConn,
					Remote: src,
					Ch:     make(chan DemuxPacket, demuxDispatchQueue),
				}
				dtlcpState.conns[key] = dc
				dtlcpState.mu.Unlock()

				capturedDC := dc
				capturedSrc := src
				capturedKey := key
				capturedHandler := g.ServeDTLCP
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DTLCP client")
					defer rt.release()
					capturedHandler(capturedDC, capturedSrc, func() {
						dtlcpState.mu.Lock()
						delete(dtlcpState.conns, capturedKey)
						dtlcpState.mu.Unlock()
					})
					return nil
				})
			} else {
				dtlcpState.mu.Unlock()
			}

			dc.lastSeen.Store(log.NowUnix())
			if !dc.Send(DemuxPacket{Data: (*pb)[:n], Addr: src, ReplyOOB: replyOOB}) {
				PacketBufPool.Put(pb)
				noteDispatchDrop("dtlcp")
			}

		case demux.ProtoDNSCrypt:
			if dnscryptState == nil || g.ServeDNSCrypt == nil {
				PacketBufPool.Put(pb)
				continue
			}
			dnscryptState.mu.Lock()
			dc, ok := dnscryptState.conns[key]
			if !ok {
				if !rt.admit() {
					// Per-client cap reached — spoofed-source flood bound.
					dnscryptState.mu.Unlock()
					PacketBufPool.Put(pb)
					continue
				}
				dc = &DemuxPacketConn{
					Shared: udpConn,
					Remote: src,
					Ch:     make(chan DemuxPacket, demuxDispatchQueue),
				}
				dnscryptState.conns[key] = dc
				dnscryptState.mu.Unlock()

				capturedDC := dc
				capturedHandler := g.ServeDNSCrypt
				// Per-client worker admission: DNSCrypt queries are stateless
				// datagrams, so each packet goes to its own goroutine — the
				// former synchronous drain (decrypt→resolve→respond inline in
				// the drain loop) let one slow upstream stall every later
				// packet of the client.  Saturated → process INLINE (mirrors
				// the dedicated listener's handleSaturated): a drop costs the
				// client its full retransmit timeout, multiplying load, while
				// inline handling blocks only this client's drain goroutine
				// (backpressure onto its queue), never the dispatch loop.
				sem := make(chan struct{}, demuxWorkersPerClient)
				m.host.Go(func() error {
					defer zdnsutil.HandlePanic("Shared DNSCrypt UDP client")
					defer rt.release()
					for {
						pkt, pktOk := <-capturedDC.Ch
						if !pktOk {
							return nil
						}
						select {
						case sem <- struct{}{}:
						default:
							// Return the pooled buffer via defer, registered
							// BEFORE the handler: a panic recovered by
							// HandlePanic up the stack must not lose the
							// 8KiB buffer (pool-return discipline, mirrors
							// dnscrypt/udp.go's single-defer design).
							saturated := capturedHandler
							if g.ServeDNSCryptSaturated != nil {
								saturated = g.ServeDNSCryptSaturated
							}
							func() {
								defer func() {
									full := pkt.Data[:cap(pkt.Data)]
									PacketBufPool.Put(&full)
								}()
								saturated(m.host.Ctx(), pkt.Data, pkt.Addr, capturedDC)
							}()
							continue
						}
						go func(pkt DemuxPacket) {
							defer func() { <-sem }()
							defer zdnsutil.HandlePanic("Shared DNSCrypt UDP query")
							defer func() {
								full := pkt.Data[:cap(pkt.Data)]
								PacketBufPool.Put(&full)
							}()
							capturedHandler(m.host.Ctx(), pkt.Data, pkt.Addr, capturedDC)
						}(pkt)
					}
				})
			} else {
				dnscryptState.mu.Unlock()
			}

			dc.lastSeen.Store(log.NowUnix())
			if !dc.Send(DemuxPacket{Data: (*pb)[:n], Addr: src, ReplyOOB: replyOOB}) {
				PacketBufPool.Put(pb)
				noteDispatchDrop("dnscrypt")
			}
		}
	}
}

// noteDispatchDrop records a dispatch-queue drop with a sampled warn — an
// attacker-rate flood must not turn this into a log-amplification vector.
func noteDispatchDrop(proto string) {
	if n := dispatchDrops.Add(1); n%1024 == 1 {
		log.Warnf("PLAIN: shared-UDP dispatch queue full, dropped datagram (%s) [%dth drop] — client will retransmit", proto, n)
	}
}

// reapIdleUDPClients closes and forgets per-client conns idle since before
// the cutoff (unix seconds) across the DTLCP, DNSCrypt and DTLS client
// maps.  Must be called from the dispatch loop — the sole channel sender —
// so a close can never race an in-flight dispatch send.  Closing the
// channels unblocks the parked client goroutines (DNSCrypt drain loop,
// DTLCP handler read, DTLS accept read), which then run their own cleanup
// callbacks; the double delete is idempotent.
func reapIdleUDPClients(dtlcpState *sharedDTLSClient, dnscryptState *sharedDNSCryptClient, dtlsPL *dtlsPacketListener, cutoff int64) {
	// Close() (not a bare close(Ch)) — the CAS guard makes a later
	// handler-side Close idempotent instead of panicking on double close.
	if dtlcpState != nil {
		dtlcpState.mu.Lock()
		for k, dc := range dtlcpState.conns {
			if dc.lastSeen.Load() < cutoff {
				delete(dtlcpState.conns, k)
				_ = dc.Close()
			}
		}
		dtlcpState.mu.Unlock()
	}
	if dnscryptState != nil {
		dnscryptState.mu.Lock()
		for k, dc := range dnscryptState.conns {
			if dc.lastSeen.Load() < cutoff {
				delete(dnscryptState.conns, k)
				_ = dc.Close()
			}
		}
		dnscryptState.mu.Unlock()
	}
	if dtlsPL != nil {
		dtlsPL.mu.Lock()
		for k, cc := range dtlsPL.clients {
			if cc.lastSeen.Load() < cutoff {
				delete(dtlsPL.clients, k)
				_ = cc.Close()
			}
		}
		dtlsPL.mu.Unlock()
	}
}

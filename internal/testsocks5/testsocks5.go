// Package testsocks5 is a minimal in-process SOCKS5 server for upstream
// proxy tests: TCP CONNECT and UDP ASSOCIATE (the two forms the upstream
// clients dial through), with hit counters so a test can assert the traffic
// actually traversed the proxy.  Test-only: no auth, no error-path
// robustness beyond the handshake.
package testsocks5

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Server is one running test proxy.
type Server struct {
	ln net.Listener

	mu          sync.Mutex
	connectHits int
	assocHits   int
}

// Start runs the proxy on a loopback port and registers its shutdown.
func Start(t *testing.T) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	s := &Server{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go s.accept()
	return s
}

// Addr is the proxy's listen address (host:port).
func (s *Server) Addr() string { return s.ln.Addr().String() }

// ConnectHits counts completed TCP CONNECT relays.
func (s *Server) ConnectHits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connectHits
}

// AssocHits counts established UDP ASSOCIATE relays.
func (s *Server) AssocHits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.assocHits
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

// handle runs the no-auth handshake and dispatches CONNECT (cmd 1) vs
// UDP ASSOCIATE (cmd 3).
func (s *Server) handle(c net.Conn) {
	defer func() { _ = c.Close() }()
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 5 {
		return
	}
	_, _ = io.ReadFull(c, make([]byte, h[1]))
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	hd := make([]byte, 4)
	if _, err := io.ReadFull(c, hd); err != nil {
		return
	}
	dst, err := readDst(c, hd[3])
	if err != nil {
		return
	}
	switch hd[1] {
	case 1: // CONNECT
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		up, dialErr := net.Dial("tcp", dst)
		if dialErr != nil {
			return
		}
		defer func() { _ = up.Close() }()
		s.mu.Lock()
		s.connectHits++
		s.mu.Unlock()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
	case 3: // UDP ASSOCIATE
		relay, relayErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if relayErr != nil {
			return
		}
		defer func() { _ = relay.Close() }()
		relayPort := relay.LocalAddr().(*net.UDPAddr).Port
		//nolint:gosec // G115: loopback relay port is protocol-bounded uint16
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)})
		s.mu.Lock()
		s.assocHits++
		s.mu.Unlock()
		relayUDP(relay)
	}
}

// relayUDP forwards datagrams between the associate's owner and exactly one
// upstream target: the first client datagram's SOCKS5 destination locks the
// session's target AND identifies the owner (the client's sending socket);
// datagrams to other addresses are dropped, and only replies from the locked
// target flow back.  One upstream socket per associate — QUIC handshakes
// send several datagrams back to back and the server must see a stable
// source address, so a per-datagram socket (which flips the source port
// every packet) breaks the handshake.
func relayUDP(relay *net.UDPConn) {
	up, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()

	var (
		mu     sync.Mutex
		target *net.UDPAddr
		owner  *net.UDPAddr
	)
	ownerReady := make(chan struct{})

	// Client → upstream: strip the 10-byte SOCKS5 header, lock target+owner
	// on the first datagram, forward.  relay.Close() unblocks this loop.
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 {
				continue
			}
			udpDst, err := net.ResolveUDPAddr("udp", readUDPDst(buf[3:n]))
			if err != nil {
				continue
			}
			mu.Lock()
			if target == nil {
				target, owner = udpDst, from
				close(ownerReady)
			} else if udpDst.IP.Equal(target.IP) && udpDst.Port == target.Port {
				owner = from // the client may legitimately rebind its socket
			}
			curTarget := target
			mu.Unlock()
			if curTarget == nil || !udpDst.IP.Equal(curTarget.IP) || udpDst.Port != curTarget.Port {
				continue
			}
			if _, err := up.WriteToUDP(buf[10:n], udpDst); err != nil {
				return
			}
		}
	}()

	// Upstream → client: wrap replies in a SOCKS5 header naming the locked
	// target and return them to the owner.  An idle cap bounds the relay —
	// tests finish their exchanges well inside it.
	resp := make([]byte, 65535)
	for {
		select {
		case <-ownerReady:
		case <-time.After(15 * time.Second):
			return
		}
		_ = up.SetReadDeadline(time.Now().Add(15 * time.Second))
		n, from, err := up.ReadFromUDP(resp)
		if err != nil {
			return
		}
		mu.Lock()
		curTarget, curOwner := target, owner
		mu.Unlock()
		if curTarget == nil || from == nil || !from.IP.Equal(curTarget.IP) || from.Port != curTarget.Port {
			continue
		}
		out := socks5DatagramHeader(curTarget.String())
		out = append(out, resp[:n]...)
		if _, err := relay.WriteToUDP(out, curOwner); err != nil {
			return
		}
	}
}

// socks5DatagramHeader builds the 10-byte SOCKS5 UDP datagram header for a
// host:port target (tests only ever use IP literals).
func socks5DatagramHeader(hostPort string) []byte {
	host, port, _ := net.SplitHostPort(hostPort)
	p := 0
	for _, c := range []byte(port) {
		p = p*10 + int(c-'0')
	}
	ip := net.ParseIP(host)
	out := []byte{0, 0, 0} // RSV, FRAG
	if ip4 := ip.To4(); ip4 != nil {
		out = append(out, 1)
		out = append(out, ip4...)
	} else {
		out = append(out, 4)
		out = append(out, ip.To16()...)
	}
	return append(out, byte(p>>8), byte(p))
}

// readDst parses the SOCKS5 address (ATYP + addr + port) from a request.
func readDst(c net.Conn, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 6)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(b[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[4:])))), nil
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", err
		}
		host := make([]byte, l[0])
		if _, err := io.ReadFull(c, host); err != nil {
			return "", err
		}
		b := make([]byte, 2)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return net.JoinHostPort(string(host), strconv.Itoa(int(binary.BigEndian.Uint16(b)))), nil
	case 4:
		b := make([]byte, 18)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(b[:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[16:])))), nil
	}
	return "", io.ErrUnexpectedEOF
}

// readUDPDst parses the embedded SOCKS5 datagram destination from an
// ATYP-first slice (the 4-byte RSV/FRAG/ATYP prefix already stripped).
func readUDPDst(b []byte) string {
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return ""
		}
		return net.JoinHostPort(net.IP(b[1:5]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[5:7]))))
	case 3:
		l := int(b[1])
		if len(b) < 2+l+2 {
			return ""
		}
		return net.JoinHostPort(string(b[2:2+l]), strconv.Itoa(int(binary.BigEndian.Uint16(b[2+l:]))))
	case 4:
		if len(b) < 19 {
			return ""
		}
		return net.JoinHostPort(net.IP(b[1:17]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(b[17:19]))))
	}
	return ""
}

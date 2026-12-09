package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
)

// startTCPServer starts a loopback TCP listener handing every accepted
// connection to srv.handleTCPConnection — the single entry both serveTCP and
// HandleSharedTCPConn (shared-port demux) funnel into.
func startTCPServer(t *testing.T, srv *Server) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleTCPConnection(context.Background(), conn)
		}
	}()
	return ln.Addr()
}

// tcpFrame prefixes b with its 2-byte big-endian length (§10.2).
func tcpFrame(b []byte) []byte {
	f := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(f, uint16(len(b))) //nolint:gosec // G115: test frames far below 65535
	copy(f[2:], b)
	return f
}

// readTCPFrame reads one length-prefixed frame; io.EOF means the server
// closed (half-closed) the connection, a deadline error means silence.
func readTCPFrame(t *testing.T, conn net.Conn, d time.Duration) ([]byte, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(d))
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(conn, b); err != nil {
		return nil, err
	}
	return b, nil
}

// certQueryBytes builds a bare provider-certificate TXT query datagram.
func certQueryBytes(t *testing.T) []byte {
	t.Helper()
	m := new(dns.Msg)
	txtRR := new(dns.TXT)
	txtRR.Hdr = dns.Header{Name: "2.dnscrypt-cert.example.com.", Class: dns.ClassINET}
	m.Question = []dns.RR{txtRR}
	if err := m.Pack(); err != nil {
		t.Fatalf("pack query: %v", err)
	}
	return m.Data[dns.MsgPrefixSize:]
}

// TestRelayTCP_Roundtrip covers §10.3-1: a length-prefixed TCP relay frame
// is validated and forwarded to the UDP target like its UDP counterpart, the
// response returns with a fresh TCP length prefix, and the connection closes
// after the single transaction (§5.4.4).
func TestRelayTCP_Roundtrip(t *testing.T) {
	target := startRelayTarget(t, func(query []byte) [][]byte {
		return [][]byte{encryptedResp(len(query) - 16)}
	})
	srv := relayServer(t, &config.RelayPolicy{AllowPrivateTargets: true, AllowNonReservedPorts: true})
	addr := startTCPServer(t, srv)

	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	inner := opaqueInner(128)
	frame := relayPacket(target.addr.Addr(), target.addr.Port(), inner)
	if _, err := conn.Write(tcpFrame(frame)); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := readTCPFrame(t, conn, relayTestTimeout)
	if err != nil {
		t.Fatalf("no relayed TCP response: %v", err)
	}
	if !bytes.Equal(resp, encryptedResp(len(inner)-16)) {
		t.Fatal("relayed TCP response content mismatch")
	}
	if got := target.queries.Load(); got != 1 {
		t.Fatalf("target queries: want 1, got %d", got)
	}
	// §5.4.4: the server half-closes after the single transaction.
	if _, err := readTCPFrame(t, conn, relayTestTimeout); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF after the single relayed response, got %v", err)
	}
}

// TestRelayTCP_RejectsNonGlobalTarget verifies §10.3-3 target validation on
// the TCP path: a private target is rejected with no response and the
// connection closes.
func TestRelayTCP_RejectsNonGlobalTarget(t *testing.T) {
	srv := relayServer(t, &config.RelayPolicy{AllowNonReservedPorts: true})
	addr := startTCPServer(t, srv)

	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	frame := relayPacket(netip.MustParseAddr("10.0.0.1"), 20000, opaqueInner(64))
	if _, err := conn.Write(tcpFrame(frame)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := readTCPFrame(t, conn, relayTestTimeout); !errors.Is(err, io.EOF) {
		t.Fatalf("rejected TCP relay query: want EOF close, got %v", err)
	}
}

// TestRelayTCP_AntiAmplification verifies the §10.3-5 response-size rule on
// the TCP path: an upstream response larger than the encapsulated query is
// dropped and a fitting one is relayed.
func TestRelayTCP_AntiAmplification(t *testing.T) {
	innerLen := 128
	target := startRelayTarget(t, func(query []byte) [][]byte {
		// First an over-amplifying answer (dropped), then a fitting one.
		return [][]byte{encryptedResp(innerLen + 100), encryptedResp(64)}
	})
	srv := relayServer(t, &config.RelayPolicy{AllowPrivateTargets: true, AllowNonReservedPorts: true})
	addr := startTCPServer(t, srv)

	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	frame := relayPacket(target.addr.Addr(), target.addr.Port(), opaqueInner(innerLen))
	if _, err := conn.Write(tcpFrame(frame)); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := readTCPFrame(t, conn, relayTestTimeout)
	if err != nil {
		t.Fatalf("no fitting response relayed over TCP: %v", err)
	}
	if len(resp) > innerLen {
		t.Fatalf("relayed %d bytes for a %d-byte query: amplification", len(resp), innerLen)
	}
	if _, err := readTCPFrame(t, conn, relayTestTimeout); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF after the single relayed response, got %v", err)
	}
}

// TestTCPOneTransactionPerConnection verifies §5.4.4: the connection serves
// exactly one transaction — the first frame is answered, a second pipelined
// frame is never answered, and the server closes the connection after the
// response instead of looping for more frames (the former RFC 7766
// pipelining worker pool).
func TestTCPOneTransactionPerConnection(t *testing.T) {
	srv := relayServer(t, nil)
	addr := startTCPServer(t, srv)

	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	// Two cert-handshake frames pipelined into one write.
	q := certQueryBytes(t)
	if _, err := conn.Write(append(tcpFrame(q), tcpFrame(q)...)); err != nil {
		t.Fatalf("write: %v", err)
	}

	resp, err := readTCPFrame(t, conn, relayTestTimeout)
	if err != nil {
		t.Fatalf("first transaction got no response: %v", err)
	}
	reply := new(dns.Msg)
	reply.Data = zdnsutil.WithWirePrefix(resp)
	if err := reply.Unpack(); err != nil {
		t.Fatalf("unpack handshake reply: %v", err)
	}
	if !reply.Response {
		t.Fatal("first frame was not answered with a DNS response")
	}

	// The second frame is discarded by the drain; the connection closes.
	if _, err := readTCPFrame(t, conn, relayTestTimeout); !errors.Is(err, io.EOF) {
		t.Fatalf("want one response then EOF (§5.4.4), got %v", err)
	}
}

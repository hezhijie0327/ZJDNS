package dnscrypt

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"

	dnscryptcrypto "zjdns/internal/dnscryptcrypto"
)

// relayCertWirePrefix is the wire-format "2.dnscrypt-cert." qname prefix —
// the marker of a relayed certificate exchange (server/protocol/dnscrypt
// carries the same constant under relayCertWirePrefix).
var relayCertWirePrefix = "\x01" + "2" + "\x0d" + "dnscrypt-cert"

// isCertResponse reports whether resp answers the certificate query payload:
// same transaction ID and the certificate qname.
func isCertResponse(resp, query []byte) bool {
	if len(resp) < 2 || len(query) < 2 ||
		resp[0] != query[0] || resp[1] != query[1] {
		return false
	}
	return bytes.Contains(resp, []byte(relayCertWirePrefix))
}

// startTestAnonymizedRelay runs an in-process Anonymized DNSCrypt relay
// (draft-denis-dprive-dnscrypt §10.3): peel the 28-byte header, forward the
// payload to the named target over UDP, relay the first acceptable response
// back — over UDP unframed, over TCP with a fresh length prefix.  UDP and
// TCP share one port, like a real relay.  udpHits counts client→relay UDP
// exchanges; tcpHits counts only the client→relay TCP leg.
func startTestAnonymizedRelay(t *testing.T) (addr string, udpHits, tcpHits func() int) {
	t.Helper()
	// UDP and TCP share one number: freeDualPort hands out one that binds on
	// both transports.
	port := freeDualPort(t)
	tl, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("relay tcp listen: %v", err)
	}
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		_ = tl.Close()
		t.Fatalf("relay udp listen: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close(); _ = tl.Close() })

	forward := func(payload []byte) []byte {
		targetIP := net.IP(payload[len(dnscryptcrypto.AnonymizedMagic) : len(dnscryptcrypto.AnonymizedMagic)+dnscryptcrypto.AnonymizedIPLen])
		portField := payload[len(dnscryptcrypto.AnonymizedMagic)+dnscryptcrypto.AnonymizedIPLen : dnscryptcrypto.AnonymizedOverhead]
		target := &net.UDPAddr{IP: targetIP, Port: int(binary.BigEndian.Uint16(portField))}
		up, dialErr := net.Dial("udp", target.String())
		if dialErr != nil {
			return nil
		}
		defer func() { _ = up.Close() }()
		inner := payload[dnscryptcrypto.AnonymizedOverhead:]
		if _, writeErr := up.Write(inner); writeErr != nil {
			return nil
		}
		_ = up.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp := make([]byte, 65535)
		m, readErr := up.Read(resp)
		if readErr != nil {
			return nil
		}
		// Anti-amplification (§10.3 item 5): encrypted responses larger than
		// the encapsulated query are refused; certificate responses are
		// exempt within the relay cap, validated by transaction ID and the
		// certificate qname (mirrors the server relay's cert handling).
		resp = resp[:m]
		if m > len(inner) && !isCertResponse(resp, inner) {
			return nil
		}
		return resp
	}

	var udpReceived, tcpReceived atomic.Int64
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			packet := buf[:n]
			if len(packet) <= dnscryptcrypto.AnonymizedOverhead ||
				!bytes.Equal(packet[:len(dnscryptcrypto.AnonymizedMagic)], dnscryptcrypto.AnonymizedMagic[:]) {
				continue
			}
			udpReceived.Add(1)
			if resp := forward(packet); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			conn, acceptErr := tl.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, lenBuf); err != nil {
					return
				}
				n := int(lenBuf[0])<<8 | int(lenBuf[1])
				packet := make([]byte, n)
				if _, err := io.ReadFull(conn, packet); err != nil {
					return
				}
				if len(packet) <= dnscryptcrypto.AnonymizedOverhead ||
					!bytes.Equal(packet[:len(dnscryptcrypto.AnonymizedMagic)], dnscryptcrypto.AnonymizedMagic[:]) {
					return
				}
				tcpReceived.Add(1)
				resp := forward(packet)
				if resp == nil {
					return
				}
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out, uint16(len(resp))) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
				copy(out[2:], resp)
				_, _ = conn.Write(out)
			}()
		}
	}()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		func() int { return int(udpReceived.Load()) },
		func() int { return int(tcpReceived.Load()) }
}

// TestAnonymizedDNSCrypt routes the whole exchange — certificate fetch and
// query — through the relay.  The cert query is padded to the probe length,
// so the target's UDP anti-amplification (response capped at the query size)
// passes and the full certificate comes back over the relay's UDP hop.
func TestAnonymizedDNSCrypt(t *testing.T) {
	targetAddr, stamp := startTestDNSCryptServer(t)
	relayAddr, relayHits, _ := startTestAnonymizedRelay(t)
	_ = targetAddr

	c := New(nil)
	server := &config.UpstreamServer{
		Address:  stamp,
		Protocol: config.ProtoDNSCrypt,
		Relay:    relayAddr,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	resp, err := c.Execute(ctx, newQuery("example.com."), server, false)
	if err != nil {
		t.Fatalf("anonymized UDP: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	// Cert fetch and the query itself rode the relay; nothing reached the
	// target directly.  Two exchanges: the padded cert probe (the cert
	// response fits it, so no TCP fallback) and the encrypted query.
	if got := relayHits(); got != 2 {
		t.Fatalf("relay saw %d exchanges, want 2 (cert probe, query)", got)
	}
}

// TestAnonymizedPrefix pins the §10.2 wire shape: magic, IPv4-mapped target
// address, big-endian port.
func TestAnonymizedPrefix(t *testing.T) {
	route, err := anonymizedRoute(context.Background(),
		&config.UpstreamServer{Relay: "203.0.113.10:5443"}, "192.0.2.1:443")
	if err != nil {
		t.Fatalf("anonymizedRoute: %v", err)
	}
	if route.dialAddr != "203.0.113.10:5443" {
		t.Errorf("dialAddr = %q", route.dialAddr)
	}
	if len(route.prefix) != dnscryptcrypto.AnonymizedOverhead {
		t.Fatalf("prefix length %d, want %d", len(route.prefix), dnscryptcrypto.AnonymizedOverhead)
	}
	if !bytes.Equal(route.prefix[:10], dnscryptcrypto.AnonymizedMagic[:]) {
		t.Error("prefix does not start with the anonymized magic")
	}
	wantIP := net.IPv4(192, 0, 2, 1).To16()
	if !bytes.Equal(route.prefix[10:26], wantIP) {
		t.Errorf("target IP field = %v, want %v", route.prefix[10:26], wantIP)
	}
	if got := binary.BigEndian.Uint16(route.prefix[26:28]); got != 443 {
		t.Errorf("target port field = %d, want 443", got)
	}
	// IPv6 targets ride verbatim.
	route6, err := anonymizedRoute(context.Background(),
		&config.UpstreamServer{Relay: "203.0.113.10:5443"}, "[2001:db8::1]:443")
	if err != nil {
		t.Fatalf("anonymizedRoute IPv6: %v", err)
	}
	if got := net.IP(route6.prefix[10:26]); !got.Equal(net.ParseIP("2001:db8::1")) {
		t.Errorf("IPv6 target field = %v", got)
	}
	// No relay configured: nil route, no prefix.
	if r, err := anonymizedRoute(context.Background(), &config.UpstreamServer{}, "192.0.2.1:443"); r != nil || err != nil {
		t.Errorf("no-relay route = %v, %v; want nil, nil", r, err)
	}
	// nil-safe wrapper: no relay means the payload passes through unchanged.
	var nilRoute *anonRoute
	payload := []byte("query")
	if got := nilRoute.anonymized(payload); !bytes.Equal(got, payload) {
		t.Errorf("nil route changed the payload: %q", got)
	}
}

// TestAnonymizedRelay_OversizedQueryUsesTCP pins §11.6: a relayed query whose
// padded wire size exceeds the UDP payload-size target (1232 bytes) rides
// TCP to the relay — the anonymized prefix can push a PQ-ciphertext-sized
// query past the target.  The query keeps its UDP padding (§11.8: the relay
// forwards the inner query upstream over UDP) and no truncated/TC exchange
// is involved: the client chooses TCP from the wire size alone.
func TestAnonymizedRelay_OversizedQueryUsesTCP(t *testing.T) {
	handler := &toggleHandler{big: true}
	_, stamp := startTestDNSCryptServerWithHandler(t, handler)
	relayAddr, udpHits, tcpHits := startTestAnonymizedRelay(t)

	c := New(nil)
	pqFalse := false
	server := &config.UpstreamServer{
		Address:    stamp,
		Protocol:   config.ProtoDNSCrypt,
		PQDNSCrypt: &pqFalse,
		Relay:      relayAddr,
	}

	// Escalate the UDP budget past the target: each big query is truncated
	// over UDP (§5.4.2) and retried over TCP, doubling minQueryLen once per
	// round — two rounds take the budget 512 → 1024 → 2048.  Every padded
	// query is then 2048 bytes (+28 prefix) — above the 1232-byte target.
	for i := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		resp, err := c.Execute(ctx, newQuery("big.example.com."), server, false)
		cancel()
		if err != nil {
			t.Fatalf("escalation query %d: %v", i, err)
		}
		if len(resp.Answer) != 40 {
			t.Fatalf("escalation query %d: want 40 answers, got %d", i, len(resp.Answer))
		}
	}
	st := cachedState(t, c)
	if got := int(st.minQueryLen.Load()); got != 2048 {
		t.Fatalf("want minQueryLen 2048 after escalation, got %d", got)
	}

	// Now a small response: no TC anywhere, yet the padded query still
	// exceeds the UDP target — it must ride the relay's TCP leg, and the
	// UDP leg must stay silent.
	handler.mu.Lock()
	handler.big = false
	handler.mu.Unlock()
	beforeUDP, beforeTCP := udpHits(), tcpHits()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	resp, err := c.Execute(ctx, newQuery("small.example.com."), server, false)
	cancel()
	if err != nil {
		t.Fatalf("oversized relayed query: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	if got := tcpHits(); got != beforeTCP+1 {
		t.Fatalf("relay TCP leg: got %d exchanges, want exactly %d more", got, beforeTCP+1)
	}
	if got := udpHits(); got != beforeUDP {
		t.Fatalf("relay UDP leg: got %d exchanges, want unchanged %d — an oversized relayed query must not ride UDP", got, beforeUDP)
	}
}

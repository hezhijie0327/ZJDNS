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
// TCP share one port, like a real relay.  hits counts the datagrams that
// arrived with the relay magic.
func startTestAnonymizedRelay(t *testing.T) (addr string, hits func() int) {
	t.Helper()
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay tcp listen: %v", err)
	}
	port := tl.Addr().(*net.TCPAddr).Port
	pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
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

	var received atomic.Int64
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
			received.Add(1)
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
				received.Add(1)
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
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), func() int { return int(received.Load()) }
}

// TestAnonymizedDNSCrypt routes the whole exchange — certificate fetch and
// query — through the relay.  The cert query is padded to the probe length,
// so the target's UDP anti-amplification (response capped at the query size)
// passes and the full certificate comes back over the relay's UDP hop.
func TestAnonymizedDNSCrypt(t *testing.T) {
	targetAddr, stamp := startTestDNSCryptServer(t)
	relayAddr, relayHits := startTestAnonymizedRelay(t)
	_ = targetAddr

	c := New(nil)
	server := &config.UpstreamServer{
		Address:         stamp,
		Protocol:        config.ProtoDNSCrypt,
		AnonymizedRelay: relayAddr,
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
		&config.UpstreamServer{AnonymizedRelay: "203.0.113.10:5443"}, "192.0.2.1:443")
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
		&config.UpstreamServer{AnonymizedRelay: "203.0.113.10:5443"}, "[2001:db8::1]:443")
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

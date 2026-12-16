package plain

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	zdnsutil "zjdns/internal/dnsutil"
	socks5 "zjdns/server/proxy/socks5"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// strayPacketConn hands the consumer loop one malformed relay datagram
// (the ErrSOCKS5Datagram sentinel) before the real answer.
type strayPacketConn struct {
	addr    net.Addr
	payload []byte
	calls   int
}

// strayDialer serves the packet conn the proxy exchange runs on.
type strayDialer struct{ conn net.PacketConn }

func (c *strayPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.calls++
	if c.calls == 1 {
		return 0, c.addr, socks5.ErrSOCKS5Datagram
	}
	return copy(p, c.payload), c.addr, nil
}

func (c *strayPacketConn) WriteTo(_ []byte, _ net.Addr) (int, error) { return 0, nil }
func (c *strayPacketConn) Close() error                              { return nil }
func (c *strayPacketConn) LocalAddr() net.Addr                       { return c.addr }
func (c *strayPacketConn) SetDeadline(time.Time) error               { return nil }
func (c *strayPacketConn) SetReadDeadline(time.Time) error           { return nil }
func (c *strayPacketConn) SetWriteDeadline(time.Time) error          { return nil }

func (d *strayDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (d *strayDialer) DialUDP(context.Context, string) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (d *strayDialer) ListenPacket(context.Context) (net.PacketConn, error) { return d.conn, nil }

// TestExchangeOneShotUDP drives the per-query-dial fallback against a local
// responder that first sends a stale-ID datagram — the exchange must skip it
// and return the first ID-matching response.
func TestExchangeOneShotUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	responder := pc.(*net.UDPConn)
	defer func() { _ = responder.Close() }()

	go func() {
		buf := make([]byte, dns.MsgPrefixSize+1500)
		for {
			n, addr, err := responder.ReadFrom(buf[dns.MsgPrefixSize:])
			if err != nil {
				return
			}
			req := new(dns.Msg)
			req.Data = append(req.Data[:0], buf[:dns.MsgPrefixSize+n]...)
			binary.BigEndian.PutUint16(req.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
			if err := req.Unpack(); err != nil {
				continue
			}
			reply := new(dns.Msg)
			zdnsutil.SetReply(reply, req)
			if err := reply.Pack(); err != nil {
				continue
			}
			// First a stale reply with a mismatched ID, then the real one —
			// bare datagrams (strip Msg.Data's length prefix).
			stale := append([]byte(nil), reply.Data[dns.MsgPrefixSize:]...)
			stale[0], stale[1] = 0xDE, 0xAD
			_, _ = responder.WriteTo(stale, addr)
			_, _ = responder.WriteTo(reply.Data[dns.MsgPrefixSize:], addr)
		}
	}()

	c := &Client{timeout: 2 * time.Second}
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	msg.ID = 0x4242
	resp, err := c.exchangeOneShotUDP(context.Background(), msg, responder.LocalAddr().String())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if resp.ID != 0x4242 || !resp.Response {
		t.Fatalf("unexpected response: id=%x qr=%v", resp.ID, resp.Response)
	}
}

// TestExchangeViaProxyUDPDiscardsMalformedDatagram pins the consumer half
// of the stray-datagram contract: a malformed relay datagram (the
// socks5.ErrSOCKS5Datagram sentinel) is skipped and the real answer behind
// it is served — the loop used to abort the whole exchange on any parse
// error.
func TestExchangeViaProxyUDPDiscardsMalformedDatagram(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	msg.ID = 0x4242
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	reply := zdnsutil.SetReply(new(dns.Msg), msg)
	if err := reply.Pack(); err != nil {
		t.Fatal(err)
	}
	conn := &strayPacketConn{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}, payload: reply.Data[dns.MsgPrefixSize:]}
	c := &Client{timeout: 2 * time.Second}
	resp, err := c.exchangeViaProxyUDP(context.Background(), msg, conn.addr.String(), &strayDialer{conn: conn})
	if err != nil {
		t.Fatalf("exchange aborted by a malformed stray datagram: %v", err)
	}
	if resp.ID != 0x4242 {
		t.Fatalf("unexpected response id %x", resp.ID)
	}
	if conn.calls != 2 {
		t.Fatalf("consumer read %d datagrams, want 2 (the stray + the answer)", conn.calls)
	}
}

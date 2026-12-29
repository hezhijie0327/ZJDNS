package transport_test

// Stack-level lifecycle tests: construction resolves every registered line
// (the blank imports below mount the line packages into this test binary).

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
	dnsutil "codeberg.org/miekg/dns/dnsutil"
	zdnsutil "zjdns/internal/dnsutil"

	_ "zjdns/server/transport/dnscrypt"
	_ "zjdns/server/transport/odoh"
	_ "zjdns/server/transport/plain"
	_ "zjdns/server/transport/tlcp"
	_ "zjdns/server/transport/tls"
)

// TestNew pins the registry contract: a constructed Stack resolves every
// registered line.
func TestNew(t *testing.T) {
	c := transport.NewStack()
	defer c.Close()
	if c == nil {
		t.Fatal("NewStack returned nil")
	}
	lines := transport.StackLines(c)
	if len(lines) != 18 {
		t.Errorf("lines built = %d, want 18 registered lines (the network lines — recursive is a resolver mode, not a line)", len(lines))
	}
	for _, name := range []string{config.ProtoUDP, config.ProtoTLS, config.ProtoODoHTLCP, config.ProtoJSON3, config.ProtoJSONTLCP} {
		if lines[name] == nil {
			t.Errorf("line %s missing", name)
		}
	}
}

// TestClose_Double pins Close idempotence: the pooled resources tolerate a
// second close (the shutdown sweep closes listeners twice by design).
func TestClose_Double(t *testing.T) {
	c := transport.NewStack()
	c.Close()
	c.Close()
}

// TestExchangeLineQuestionMismatch pins the Stack boundary question check
// (RFC 7766 §7): an authenticated line answering a DIFFERENT question is
// rejected with ErrQuestionMismatch (the lines verify only the ID — DoQ:
// ID-0 — the AEAD tag, or the nonce), and a matching answer passes.
func TestExchangeLineQuestionMismatch(t *testing.T) {
	c := transport.NewStack()
	defer c.Close()

	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.ID = 0x1234
	server := &config.UpstreamServer{Address: "stub.test:443", Protocol: config.ProtoHTTPS}

	mismatch := dnsutil.SetQuestion(new(dns.Msg), "other.example.", dns.TypeA)
	mismatch.ID = query.ID
	mismatch.Response = true
	c.WrapLine(config.ProtoHTTPS, func(transport.Transport) transport.Transport {
		return transport.TransportFunc(func(_ context.Context, q *transport.Query) (*transport.Response, error) {
			return &transport.Response{Msg: mismatch, Protocol: q.Server.Protocol}, nil
		})
	})
	res := c.ExecuteQuery(context.Background(), query, server)
	if !errors.Is(res.Error, transport.ErrQuestionMismatch) {
		t.Fatalf("mismatched answer accepted: err=%v, want ErrQuestionMismatch", res.Error)
	}
	if res.Response != nil {
		t.Fatalf("mismatched answer served: %+v", res.Response)
	}

	matching := zdnsutil.SetReply(new(dns.Msg), query)
	c.WrapLine(config.ProtoHTTPS, func(transport.Transport) transport.Transport {
		return transport.TransportFunc(func(_ context.Context, q *transport.Query) (*transport.Response, error) {
			return &transport.Response{Msg: matching, Protocol: q.Server.Protocol}, nil
		})
	})
	res = c.ExecuteQuery(context.Background(), query, server)
	if res.Error != nil {
		t.Fatalf("matching answer rejected: %v", res.Error)
	}
}

// TestProxyDialerFailClosed pins A8-6: an upstream whose proxy fails to
// construct gets a FAILING dialer, never a nil one — every dial errors with
// the redacted proxy identity instead of silently downgrading to a direct
// dial (a typo'd proxy URL must not reroute upstream traffic
// plaintext-direct).  The failure is not cached: a fixed URL recovers.
func TestProxyDialerFailClosed(t *testing.T) {
	c := transport.NewStack()
	defer c.Close()
	server := &config.UpstreamServer{Address: "upstream.test:53", Proxy: "socks4://proxy.test:1080"}
	d := transport.StackProxyDialer(c, server)
	if d == nil {
		t.Fatal("nil dialer for a configured proxy — every transport would silently dial direct")
	}
	if _, err := d.DialContext(context.Background(), "tcp", "upstream.test:53"); err == nil || !strings.Contains(err.Error(), "proxy dialer unavailable for socks5://proxy.test:1080") {
		t.Fatalf("dial error = %v, want the fail-closed cause", err)
	}
	// An empty proxy stays the direct-dial contract (nil dialer).
	if transport.StackProxyDialer(c, &config.UpstreamServer{Address: "upstream.test:53"}) != nil {
		t.Fatal("nil-proxy upstream must keep the nil dialer (direct dial)")
	}
}

// TestStackProxyDial: ECS egress detection borrows the first proxied
// upstream's outbound dialer — nil when no upstream is proxied (direct
// detection), the cached dialer when one is, and the fail-closed dialer
// when that proxy is unconstructible (a broken proxy must not send the
// detection probe out directly, leaking the route ECS would advertise).
func TestStackProxyDial(t *testing.T) {
	c := transport.NewStack()
	defer c.Close()

	if d := c.ProxyDial([]config.UpstreamServer{{Address: "a.test:53"}, {Address: "b.test:53"}}); d != nil {
		t.Fatal("no proxied upstream must yield a nil dialer (direct detection)")
	}
	upstreams := []config.UpstreamServer{{Address: "a.test:53"}, {Address: "b.test:53", Proxy: "socks5://127.0.0.1:1"}}
	d := c.ProxyDial(upstreams)
	if d == nil || d != c.ProxyDial(upstreams) {
		t.Fatal("a proxied upstream must yield its dialer, cached across calls")
	}
	broken := c.ProxyDial([]config.UpstreamServer{{Address: "b.test:53", Proxy: "socks4://proxy.test:1080"}})
	if _, err := broken.DialContext(context.Background(), "tcp", "api.example.com:443"); err == nil || !strings.Contains(err.Error(), "proxy dialer unavailable") {
		t.Fatalf("broken proxy: err = %v, want the fail-closed cause", err)
	}
}

// TestUnavailableProxyNeverDialsDirect is the end-to-end half of A8-6: a
// UDP upstream with an unconstructible proxy must fail the query — a nil
// dialer here means every line silently downgrades to a direct dial and
// the local (would-be-proxied) upstream answers in the clear.
func TestUnavailableProxyNeverDialsDirect(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, dns.MsgPrefixSize+dns.MaxMsgSize)
		for {
			// Read at MsgPrefixSize so the fork-style frame assembles: the
			// length prefix is written OVER the reserved bytes, never over
			// the message ID.
			n, addr, err := pc.ReadFrom(buf[dns.MsgPrefixSize:])
			if err != nil {
				return
			}
			req := new(dns.Msg)
			req.Data = append(req.Data[:0], buf[:dns.MsgPrefixSize+n]...)
			binary.BigEndian.PutUint16(req.Data, uint16(n)) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
			if err := req.Unpack(); err != nil {
				continue
			}
			reply := zdnsutil.SetReply(new(dns.Msg), req)
			// Two A answers: the spoofguard collect machine fast-accepts a
			// multi-answer response, so the direct-dial downgrade (the red
			// case) completes quickly instead of stalling in the
			// ambiguity-confirm window.
			answer := &dns.A{Hdr: dns.Header{Name: req.Question[0].Header().Name, TTL: 60, Class: dns.ClassINET}, Addr: netip.MustParseAddr("93.184.216.34")}
			reply.Answer = append(reply.Answer, answer, answer)
			if err := reply.Pack(); err != nil {
				continue
			}
			_, _ = pc.WriteTo(reply.Data[2:], addr) // bare datagram
		}
	}()

	c := transport.NewStack()
	defer c.Close()
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	srv := &config.UpstreamServer{
		Address:  pc.LocalAddr().String(),
		Protocol: config.ProtoUDP,
		Proxy:    "socks4://proxy.test:1080",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := c.ExecuteQuery(ctx, msg, srv)
	if res.Error == nil {
		t.Fatal("query answered with a configured-but-broken proxy — the transport silently dialed DIRECT")
	}
	if !strings.Contains(res.Error.Error(), "proxy dialer unavailable") {
		t.Fatalf("error = %v, want the fail-closed cause", res.Error)
	}
}

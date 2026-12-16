package pool

import (
	"context"
	"net"
	"testing"
	"time"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestConnBare_ResponseIDEqualsLength pins the pooled RFC 8094 §3.3 read
// path against the framing collision: a bare response whose message ID
// equals its own length minus the 2-byte prefix passes the frame test and
// never unpacks as a frame, so the record used to be dropped and the query
// waited out its whole budget (the deterministic fail count of the dtls load
// row).  It must be delivered.
func TestConnBare_ResponseIDEqualsLength(t *testing.T) {
	server, client := net.Pipe()
	defer func() { _ = server.Close() }()
	conn := newBareConn("fake", client, 16)
	defer conn.close()

	query := dnsutil.SetQuestion(new(dns.Msg), "collide.example.org.", dns.TypeA)

	// The reply mirrors the question and the ID does not change its packed
	// length: measure it, then pin the connection's next tracking ID to bare
	// length - prefix — the value the frame test misreads as a length.
	template := zdnsutil.SetReply(new(dns.Msg), query)
	if err := template.Pack(); err != nil {
		t.Fatalf("pack template: %v", err)
	}
	wantID := len(template.Data) - 2*dns.MsgPrefixSize
	conn.nextID.Store(uint32(wantID - 1)) //nolint:gosec // G115: test message length, protocol-bounded

	go func() {
		buf := make([]byte, dns.MaxMsgSize)
		n, err := server.Read(buf) // the bare query, one record per Read on net.Pipe
		if err != nil {
			return
		}
		req := new(dns.Msg)
		req.Data = zdnsutil.WithWirePrefix(buf[:n])
		if err := req.Unpack(); err != nil {
			return
		}
		// Answer the question alone: the exchange attaches a keepalive option
		// to the query, which would lengthen a reply that mirrored it.
		bare := new(dns.Msg)
		bare.ID = req.ID
		bare.Question = req.Question
		resp := zdnsutil.SetReply(new(dns.Msg), bare)
		if err := resp.Pack(); err != nil {
			return
		}
		_, _ = server.Write(resp.Data[dns.MsgPrefixSize:])
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	resp, err := conn.Exchange(ctx, query)
	if err != nil {
		t.Fatalf("exchange: %v — the bare response whose ID equals its length was dropped", err)
	}
	if q := resp.Question[0].Header().Name; q != "collide.example.org." {
		t.Fatalf("response question = %q, want collide.example.org.", q)
	}
}

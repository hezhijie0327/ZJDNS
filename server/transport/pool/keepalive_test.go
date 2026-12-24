package pool

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	zdnsutil "zjdns/internal/dnsutil"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// keepaliveConnPair is a fake DNS connection whose responses advertise the
// given edns-tcp-keepalive TIMEOUT (RFC 7828 §3.3.2); every received query
// is delivered on the returned channel so tests can assert the outbound
// option.
func keepaliveConnPair(units uint16) (client net.Conn, queries <-chan *dns.Msg, closeFn func()) {
	server, client := net.Pipe()
	qch := make(chan *dns.Msg, 8)
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()

		var lengthBuf [zdnsutil.DNSFramePrefixLen]byte
		for {
			if _, err := io.ReadFull(server, lengthBuf[:]); err != nil {
				return
			}
			msgLen := binary.BigEndian.Uint16(lengthBuf[:])
			body := make([]byte, msgLen)
			if _, err := io.ReadFull(server, body); err != nil {
				return
			}
			req := new(dns.Msg)
			req.Data = zdnsutil.WithWirePrefix(body)
			if err := req.Unpack(); err != nil {
				return
			}
			req.Data = nil
			qch <- req

			resp := zdnsutil.SetReply(new(dns.Msg), req)
			resp.Pseudo = append(resp.Pseudo, &dns.TCPKEEPALIVE{Timeout: units})
			if err := resp.Pack(); err != nil {
				return
			}
			respLen := make([]byte, zdnsutil.DNSFramePrefixLen)
			binary.BigEndian.PutUint16(respLen, uint16(len(resp.Data)-dns.MsgPrefixSize)) //nolint:gosec // G115: DNS length prefix — max 65535 fits uint16
			if _, err := server.Write(respLen); err != nil {
				return
			}
			if _, err := server.Write(resp.Data[dns.MsgPrefixSize:]); err != nil {
				return
			}
		}
	}()

	return client, qch, func() {
		_ = server.Close()
		_ = client.Close()
		<-done
	}
}

// TestConnExchangeAttachesKeepalive verifies the RFC 7828 §3.2.1 outbound
// signalling on a pooled stream exchange: the query carries the option with
// no TIMEOUT value, and a positive advertisement is honoured on the conn.
func TestConnExchangeAttachesKeepalive(t *testing.T) {
	client, queries, closeFn := keepaliveConnPair(150) // 15s
	defer closeFn()

	conn := newConn("fake", client, 16)
	defer conn.close()

	msg := dnsutil.SetQuestion(new(dns.Msg), "keepalive.example.com.", dns.TypeA)
	if _, err := conn.Exchange(t.Context(), msg); err != nil {
		t.Fatalf("exchange: %v", err)
	}

	q := <-queries
	var ka *dns.TCPKEEPALIVE
	for _, o := range q.Pseudo {
		if v, ok := o.(*dns.TCPKEEPALIVE); ok {
			ka = v
		}
	}
	if ka == nil {
		t.Fatal("outbound query carries no edns-tcp-keepalive option (RFC 7828 §3.2.1)")
	}
	if ka.Timeout != 0 {
		t.Fatalf("client query TIMEOUT = %d, want 0 (RFC 7828 §3.2.1: clients MUST omit the value)", ka.Timeout)
	}
	if got := conn.keepaliveTimeout.Load(); got != int64(15*time.Second) {
		t.Fatalf("keepaliveTimeout = %v, want 15s (RFC 7828 §3.2.2: honour the advertisement)", time.Duration(got))
	}
}

// TestConnExchangePopsKeepalive pins the Query-contract restore (RFC 7828
// §3.3.1): the keepalive option is connection-scoped, not message-scoped —
// the exchange pops it again so fan-out callers re-sending the same Msg to
// other lines never carry it over a datagram wire.  An option the CALLER
// attached predates the exchange and is not ours to remove.
func TestConnExchangePopsKeepalive(t *testing.T) {
	client, _, closeFn := keepaliveConnPair(150) // 15s
	defer closeFn()

	conn := newConn("fake", client, 16)
	defer conn.close()

	msg := dnsutil.SetQuestion(new(dns.Msg), "keepalive.example.com.", dns.TypeA)
	if _, err := conn.Exchange(t.Context(), msg); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	for _, o := range msg.Pseudo {
		if _, ok := o.(*dns.TCPKEEPALIVE); ok {
			t.Fatal("the attached keepalive option survived the exchange — fan-out callers re-send this Msg to datagram lines (RFC 7828 §3.3.1: TCP-only option)")
		}
	}

	// A caller-attached option predates the exchange and must survive it.
	msg2 := dnsutil.SetQuestion(new(dns.Msg), "keepalive.example.com.", dns.TypeA)
	msg2.Pseudo = append(msg2.Pseudo, &dns.TCPKEEPALIVE{})
	if _, err := conn.Exchange(t.Context(), msg2); err != nil {
		t.Fatalf("second exchange: %v", err)
	}
	found := false
	for _, o := range msg2.Pseudo {
		if _, ok := o.(*dns.TCPKEEPALIVE); ok {
			found = true
		}
	}
	if !found {
		t.Fatal("a caller-attached keepalive option was removed — restore means restore")
	}
}

// TestConnKeepaliveCloseRequest verifies the §3.2.2 TIMEOUT=0 semantics: the
// exchange that received it still succeeds, the connection admits no further
// queries (IsFull) and closes once drained.
func TestConnKeepaliveCloseRequest(t *testing.T) {
	client, _, closeFn := keepaliveConnPair(0)
	defer closeFn()

	conn := newConn("fake", client, 16)
	defer conn.close()

	msg := dnsutil.SetQuestion(new(dns.Msg), "close.example.com.", dns.TypeA)
	if _, err := conn.Exchange(t.Context(), msg); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if got := conn.keepaliveTimeout.Load(); got != keepaliveCloseIdle {
		t.Fatalf("keepaliveTimeout = %v, want the close sentinel", time.Duration(got))
	}
	if !conn.IsDead() {
		t.Fatal("drained connection still alive after a keepalive close request (RFC 7828 §3.2.2)")
	}
}

// TestConnKeepaliveCloseWaitsForInflight verifies the close is deferred while
// another exchange is in flight, and fires when the last one drains.
func TestConnKeepaliveCloseWaitsForInflight(t *testing.T) {
	client, _, closeFn := keepaliveConnPair(0)
	defer closeFn()

	conn := newConn("fake", client, 16)
	defer conn.close()

	// A concurrent exchange holds the connection open.
	conn.inFlight.Add(1)
	conn.applyKeepalive(&dns.Msg{Pseudo: []dns.RR{&dns.TCPKEEPALIVE{}}})
	if conn.IsDead() {
		t.Fatal("connection closed while exchanges are still outstanding (RFC 7828 §3.2.2: close only after all outstanding responses)")
	}
	if !conn.IsFull() {
		t.Fatal("close-requested connection still selectable for new queries (RFC 7828 §3.2.2: send no more queries)")
	}

	conn.inFlight.Add(-1)
	conn.afterExchange()
	if !conn.IsDead() {
		t.Fatal("connection still alive after draining a keepalive close request")
	}
}

// TestConnKeepaliveIdleOverrideCloses verifies the honoured advertisement
// bounds the idle period: with nothing in flight, a 200ms advertisement
// closes the connection well within the default 60s idle window; a response
// without the option keeps the connection open.
func TestConnKeepaliveIdleOverrideCloses(t *testing.T) {
	client, _, closeFn := keepaliveConnPair(2) // 200ms
	defer closeFn()

	conn := newConn("fake", client, 16)
	msg := dnsutil.SetQuestion(new(dns.Msg), "idle.example.com.", dns.TypeA)
	if _, err := conn.Exchange(t.Context(), msg); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	// The exchange completed — with the connection idle, the 200ms deadline
	// is armed and the readLoop must retire the connection on it.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if conn.IsDead() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("connection not closed within 2s of a 200ms keepalive advertisement (RFC 7828 §3.2.2: close before the timeout expires)")
}

// TestConnExchangeDatagramNoKeepalive pins RFC 7828 §3.2.1 on the framed
// datagram conn (DTLCP, GM/T 0128): the option is TCP-transport-scoped, and
// a length-prefixed conn over UDP is still UDP — the exchange must not
// attach the keepalive option the stream conns attach.
func TestConnExchangeDatagramNoKeepalive(t *testing.T) {
	client, queries, closeFn := keepaliveConnPair(150) // 15s
	defer closeFn()

	conn := newDatagramConn("fake", client, 16)
	defer conn.close()

	msg := dnsutil.SetQuestion(new(dns.Msg), "keepalive.example.com.", dns.TypeA)
	if _, err := conn.Exchange(t.Context(), msg); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	q := <-queries
	for _, o := range q.Pseudo {
		if _, ok := o.(*dns.TCPKEEPALIVE); ok {
			t.Fatal("framed datagram conn carries edns-tcp-keepalive (RFC 7828 §3.2.1: UDP transport MUST NOT)")
		}
	}
}

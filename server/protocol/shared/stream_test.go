// ServeStream tests over a real loopback TCP pair: pipelined out-of-order
// responses, the half-close flush, nil responses, malformed frames, the
// worker cap and the client-name hook.

package shared

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// streamHandlerFunc adapts a function to edns.DNSHandler.
type streamHandlerFunc func(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg

func (f streamHandlerFunc) ServeDNS(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
	return f(req, meta)
}

// startStreamServer serves one accepted loopback connection with
// ServeStream and returns the connected client.
func startStreamServer(tb testing.TB, handler edns.DNSHandler, cfg *StreamConfig) net.Conn {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		defer close(served)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		ServeStream(conn, ctx, handler, cfg)
		_ = conn.Close()
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		tb.Fatalf("dial: %v", err)
	}
	tb.Cleanup(func() {
		cancel()
		_ = client.Close()
		_ = ln.Close()
		<-served
	})
	return client
}

// testStreamConfig is a plain-TCP shaped configuration with a short idle
// timeout so a stuck connection fails a test instead of hanging it.
func testStreamConfig() *StreamConfig {
	return &StreamConfig{
		Prefix:      "TEST",
		Meta:        &edns.RequestMeta{Protocol: config.ProtoTCP},
		IdleTimeout: 5 * time.Second,
	}
}

// streamQuery builds a framed A query for qname.
func streamQuery(tb testing.TB, id uint16, qname string) []byte {
	tb.Helper()
	msg := dnsutil.SetQuestion(new(dns.Msg), qname, dns.TypeA)
	msg.ID = id
	buf := pool.DefaultBuffer.Get()
	frame, _, ok := zdnsutil.PackStreamFrame(buf, msg)
	if !ok {
		tb.Fatal("pack query")
	}
	out := bytes.Clone(frame)
	pool.DefaultBuffer.Put(buf)
	return out
}

// readStreamFrame reads one response frame and unpacks it.
func readStreamFrame(tb testing.TB, conn net.Conn) *dns.Msg {
	tb.Helper()
	var lengthBuf [zdnsutil.DNSFramePrefixLen]byte
	if _, err := io.ReadFull(conn, lengthBuf[:]); err != nil {
		tb.Fatalf("read frame length: %v", err)
	}
	frame := make([]byte, zdnsutil.DNSFramePrefixLen+int(binary.BigEndian.Uint16(lengthBuf[:])))
	copy(frame, lengthBuf[:])
	if _, err := io.ReadFull(conn, frame[zdnsutil.DNSFramePrefixLen:]); err != nil {
		tb.Fatalf("read frame body: %v", err)
	}
	resp := new(dns.Msg)
	resp.Data = frame
	if err := resp.Unpack(); err != nil {
		tb.Fatalf("unpack response: %v", err)
	}
	resp.Data = nil
	return resp
}

// writeBurst frames the queries and sends them in one write.
func writeBurst(tb testing.TB, conn net.Conn, count int) {
	tb.Helper()
	var burst []byte
	for i := 1; i <= count; i++ {
		burst = append(burst, streamQuery(tb, uint16(i), "example.com.")...)
	}
	if _, err := conn.Write(burst); err != nil {
		tb.Fatalf("write: %v", err)
	}
}

// readResponses reads count responses and returns their IDs as a set.
func readResponses(tb testing.TB, conn net.Conn, count int) map[uint16]bool {
	tb.Helper()
	seen := make(map[uint16]bool, count)
	for range count {
		seen[readStreamFrame(tb, conn).ID] = true
	}
	return seen
}

// echoHandler answers every query with an empty NOERROR reply.
func echoHandler() edns.DNSHandler {
	return streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
}

// TestServeStream_Query pins the single round trip: the response echoes the
// query and the handler sees the connection's request metadata.
func TestServeStream_Query(t *testing.T) {
	metas := make(chan *edns.RequestMeta, 1)
	handler := streamHandlerFunc(func(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
		metas <- meta
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	cfg := testStreamConfig()
	cfg.Meta = &edns.RequestMeta{Protocol: config.ProtoTLS, IsSecure: true}
	client := startStreamServer(t, handler, cfg)

	writeBurst(t, client, 1)
	resp := readStreamFrame(t, client)
	if resp.ID != 1 || !resp.Response || len(resp.Question) != 1 || resp.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected response: %s", resp)
	}
	meta := <-metas
	if meta.Protocol != config.ProtoTLS || !meta.IsSecure || !meta.ClientIP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("handler meta = %+v, want secure ProtoTLS from 127.0.0.1", meta)
	}
}

// TestServeStream_PipelinedOutOfOrder pins RFC 7766 pipelining: a burst of
// queries is served concurrently and answered in completion order — a
// serial loop would answer the first query first.
func TestServeStream_PipelinedOutOfOrder(t *testing.T) {
	const queries = 8
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		time.Sleep(time.Duration(queries-int(req.ID)) * 30 * time.Millisecond) // earlier queries answer last
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client := startStreamServer(t, handler, testStreamConfig())

	writeBurst(t, client, queries)
	if first := readStreamFrame(t, client).ID; first != queries {
		t.Fatalf("first response ID = %d, want %d (the last query answers first)", first, queries)
	}
	if seen := readResponses(t, client, queries-1); len(seen) != queries-1 {
		t.Fatalf("got %d distinct responses, want %d", len(seen), queries-1)
	}
}

// TestServeStream_HalfCloseFlushes pins the readClean path: a client that
// sends a query and half-closes still receives the response.
func TestServeStream_HalfCloseFlushes(t *testing.T) {
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		time.Sleep(100 * time.Millisecond)
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client := startStreamServer(t, handler, testStreamConfig())

	writeBurst(t, client, 1)
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if resp := readStreamFrame(t, client); resp.ID != 1 {
		t.Fatalf("response ID = %d, want 1", resp.ID)
	}
	// The server closes once the response has flushed.
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read after response = %v, want EOF", err)
	}
}

// TestServeStream_NilResponseKeepsServing pins the drop path: a nil response
// writes nothing and the connection stays in frame sync for later queries.
func TestServeStream_NilResponseKeepsServing(t *testing.T) {
	// Drop by query, not by call order: pipelined workers run concurrently.
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		if req.Question[0].Header().Name == "drop.example.org." {
			return nil
		}
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client := startStreamServer(t, handler, testStreamConfig())

	var burst []byte
	burst = append(burst, streamQuery(t, 1, "drop.example.org.")...)
	burst = append(burst, streamQuery(t, 2, "keep.example.org.")...)
	if _, err := client.Write(burst); err != nil {
		t.Fatalf("write: %v", err)
	}
	if resp := readStreamFrame(t, client); resp.ID != 2 {
		t.Fatalf("response ID = %d, want 2 (query 1 dropped)", resp.ID)
	}
	if _, err := client.Write(streamQuery(t, 3, "sync.example.org.")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if resp := readStreamFrame(t, client); resp.ID != 3 {
		t.Fatalf("response ID = %d, want 3 — the connection lost frame sync", resp.ID)
	}
}

// TestServeStream_BadFrames pins the malformed-frame handling: a zero
// length closes the connection, while a frame that fails Unpack is answered
// with FORMERR (RFC 8906 §4) and the connection stays in frame sync.
func TestServeStream_BadFrames(t *testing.T) {
	handler := echoHandler()

	t.Run("zero length closes", func(t *testing.T) {
		client := startStreamServer(t, handler, testStreamConfig())
		if _, err := client.Write([]byte{0, 0}); err != nil {
			t.Fatalf("write: %v", err)
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("read = %v, want EOF", err)
		}
	})

	t.Run("garbage answered with FORMERR", func(t *testing.T) {
		client := startStreamServer(t, handler, testStreamConfig())
		// 12 bytes of 0xFF: every header count set, no section data behind.
		burst := append([]byte{0, 12}, bytes.Repeat([]byte{0xFF}, 12)...)
		burst = append(burst, streamQuery(t, 1, "example.com.")...)
		if _, err := client.Write(burst); err != nil {
			t.Fatalf("write: %v", err)
		}
		// RFC 8906 §4: the unparseable frame is answered, not dropped — ID
		// echoed, no question (the garbage counts parse to nothing).
		formErr := readStreamFrame(t, client)
		if formErr.ID != 0xFFFF || formErr.Rcode != dns.RcodeFormatError || len(formErr.Question) != 0 {
			t.Fatalf("garbage frame response = %v, want FORMERR echoing ID 0xFFFF without a question", formErr)
		}
		// The pipelined good query right behind it still answers.
		if resp := readStreamFrame(t, client); resp.ID != 1 {
			t.Fatalf("response ID = %d, want 1", resp.ID)
		}
		// The connection stays usable for a subsequent query.
		if _, err := client.Write(streamQuery(t, 2, "example.com.")); err != nil {
			t.Fatalf("write: %v", err)
		}
		if resp := readStreamFrame(t, client); resp.ID != 2 {
			t.Fatalf("response ID = %d, want 2 — the connection lost frame sync", resp.ID)
		}
	})

	t.Run("FORMERR echoes the question", func(t *testing.T) {
		client := startStreamServer(t, handler, testStreamConfig())
		// Header promising an answer RR that never follows — Unpack fails,
		// but the question parses and must be echoed (RFC 8906 §4).
		body := []byte{0x02, 0x02, 0x01, 0x00, 0, 1, 0, 1, 0, 0, 0, 0}
		body = append(body, "\x07example\x03com\x00"...)
		body = append(body, 0, 1, 0, 1)                      // QTYPE=A QCLASS=IN
		frame := append([]byte{0, byte(len(body))}, body...) //nolint:gosec // G115: frame length ≤ MaxMsgSize, fits a byte in this test
		if _, err := client.Write(frame); err != nil {
			t.Fatalf("write: %v", err)
		}
		formErr := readStreamFrame(t, client)
		if formErr.ID != 0x0202 || formErr.Rcode != dns.RcodeFormatError || len(formErr.Question) != 1 ||
			formErr.Question[0].Header().Name != "example.com." {
			t.Fatalf("bad body response = %v, want FORMERR echoing the example.com. question", formErr)
		}
	})
}

// TestServeStream_IdleTimeoutCoversWholeMessage pins RFC 7766 §6.2.3: the
// idle deadline armed before the length prefix covers prefix AND body — a
// client that sends the prefix and stalls is closed after ONE idle timeout,
// not two.
func TestServeStream_IdleTimeoutCoversWholeMessage(t *testing.T) {
	const idle = 200 * time.Millisecond
	client := startStreamServer(t, echoHandler(), &StreamConfig{
		Prefix:      "TEST",
		Meta:        &edns.RequestMeta{Protocol: config.ProtoTCP},
		IdleTimeout: idle,
	})
	// Prefix announcing a 64-byte body, then stall — the body never comes.
	if _, err := client.Write([]byte{0, 64}); err != nil {
		t.Fatalf("write: %v", err)
	}
	start := time.Now()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("read = %v, want EOF (connection closed at the idle timeout)", err)
	}
	if elapsed := time.Since(start); elapsed >= 2*idle {
		t.Fatalf("close took %v — the prefix re-armed the idle deadline (double window)", elapsed)
	}
}

// TestServeStream_WorkerCap pins the per-connection worker bound: at most
// DefaultMaxPipe queries run concurrently, the rest wait for a slot.
func TestServeStream_WorkerCap(t *testing.T) {
	const queries = 4 * config.DefaultMaxPipe
	var entered atomic.Int32
	release := make(chan struct{})
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		entered.Add(1)
		<-release
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client := startStreamServer(t, handler, testStreamConfig())

	writeBurst(t, client, queries)

	// Cap many workers must have started and be blocked; a slot frees only
	// on release, so no more may start however long the reader waits.
	deadline := time.Now().Add(5 * time.Second)
	for entered.Load() < int32(config.DefaultMaxPipe) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if got := entered.Load(); got != int32(config.DefaultMaxPipe) {
		t.Fatalf("%d workers entered, want exactly the cap %d", got, config.DefaultMaxPipe)
	}
	close(release)

	if seen := readResponses(t, client, queries); len(seen) != queries {
		t.Fatalf("got %d distinct responses, want %d", len(seen), queries)
	}
}

// TestServeStream_ClientNameHook pins the handshake-ordered credential: the
// hook runs once, after the first frame arrives, and its result reaches
// every query's metadata.
func TestServeStream_ClientNameHook(t *testing.T) {
	const queries = 3
	var calls atomic.Int32
	metas := make(chan *edns.RequestMeta, queries)
	handler := streamHandlerFunc(func(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
		metas <- meta
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	cfg := testStreamConfig()
	cfg.ClientName = func(net.Conn) string {
		calls.Add(1)
		return "alice"
	}
	client := startStreamServer(t, handler, cfg)

	writeBurst(t, client, queries)
	readResponses(t, client, queries)
	for range queries {
		if meta := <-metas; meta.ClientName != "alice" {
			t.Fatalf("handler saw ClientName %q, want %q", meta.ClientName, "alice")
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ClientName hook ran %d times, want once", got)
	}
}

// A recovered handler panic must kill one query, not one of the sixteen
// workers: the guard wraps the task body, so the worker survives and the
// next frame is still served (a full frame of panics would otherwise park
// the reader past its idle timeout with a full task buffer).
func TestServeStreamWorkerSurvivesPanic(t *testing.T) {
	// Sixteen frames panic — one per worker.  With the guard on the task
	// body every worker survives and the seventeenth (clean) frame is
	// answered; with the guard on the worker frame (the round-1 defect)
	// every worker retires and that frame is never served.  Two frames
	// cannot tell the shapes apart — a spare worker covers either.
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		if req.ID <= config.DefaultMaxPipe {
			panic("frames 1..16 blow up, one per worker")
		}
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	conn := startStreamServer(t, handler, testStreamConfig())
	for id := 1; id <= config.DefaultMaxPipe; id++ {
		if _, err := conn.Write(streamQuery(t, uint16(id), "www.bench.test.")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write(streamQuery(t, config.DefaultMaxPipe+1, "www.bench.test.")); err != nil {
		t.Fatal(err)
	}
	// The framing test cannot rely on scheduler timing — read up to the
	// panic frames' (non-)responses is impossible, so read exactly one
	// frame with a hard deadline: only the clean frame ever answers.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp := readStreamFrame(t, conn)
	if resp.ID != config.DefaultMaxPipe+1 {
		t.Fatalf("post-panic response ID = %d, want %d (only the clean frame answers)", resp.ID, config.DefaultMaxPipe+1)
	}
}

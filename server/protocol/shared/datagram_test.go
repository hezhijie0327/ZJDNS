// ServeDatagrams tests over a real loopback UDP pair: the single round trip,
// worker concurrency, the saturation drop, malformed frames, the idle
// timeout and the failed-write close.

package shared

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// datagramTestConn adapts a net.PacketConn to the net.Conn datagram
// semantics ServeDatagrams reads with: Read returns one datagram and
// remembers its source; Write answers the last source.
type datagramTestConn struct {
	net.PacketConn
	peer atomic.Pointer[net.UDPAddr]
}

// scriptedTransientConn fails its first read with a transient error that is
// not a timeout, then behaves as the conn it wraps.
type scriptedTransientConn struct {
	net.Conn
	failed atomic.Bool
}

// errScriptedTransient is transient by IsTemporaryError's message rule only.
var errScriptedTransient = errors.New("temporary scripted read failure")

func (c *datagramTestConn) Read(p []byte) (int, error) {
	n, src, err := c.ReadFrom(p)
	if err != nil {
		return 0, err
	}
	peer, _ := src.(*net.UDPAddr)
	c.peer.Store(peer)
	return n, nil
}

func (c *datagramTestConn) Write(p []byte) (int, error) {
	peer := c.peer.Load()
	if peer == nil {
		return 0, io.ErrClosedPipe // no datagram received yet — no peer to answer
	}
	return c.WriteTo(p, peer)
}

func (c *datagramTestConn) RemoteAddr() net.Addr { return c.peer.Load() }

// testDatagramConfig is a plain configuration with a short idle timeout; its
// write hook packs the response as one RFC 1035 frame.
func testDatagramConfig() *DatagramConfig {
	return &DatagramConfig{
		Prefix:      "TEST",
		Name:        "DATAGRAM",
		Meta:        &edns.RequestMeta{Protocol: config.ProtoDTLS},
		IdleTimeout: 5 * time.Second,
		Write:       writePlainFrame,
	}
}

// writePlainFrame packs resp into a pooled frame buffer and writes it in the
// framing the query used.
func writePlainFrame(conn net.Conn, resp *dns.Msg, framed bool) bool {
	defer pool.DefaultMessage.Put(resp)
	buf := pool.DefaultBuffer.Get()
	frame, _, ok := zdnsutil.PackStreamFrame(buf, resp)
	if !ok {
		pool.DefaultBuffer.Put(buf)
		return false
	}
	if !framed {
		frame = frame[zdnsutil.DNSFramePrefixLen:]
	}
	_, err := conn.Write(frame)
	pool.DefaultBuffer.Put(buf)
	return err == nil
}

// startDatagramServer runs ServeDatagrams on a loopback UDP socket and
// returns a connected client plus a channel closed once the loop returns.
// The transports the loop serves know their peer before the first read (the
// handshake established it); the adapter learns it from a probe datagram so
// the loop starts with the same RemoteAddr.
func startDatagramServer(tb testing.TB, handler edns.DNSHandler, cfg *DatagramConfig) (client net.Conn, done <-chan struct{}) {
	tb.Helper()
	return startDatagramServerWrapped(tb, handler, cfg, nil)
}

// startDatagramServerWrapped is startDatagramServer with the server side of
// the pair passed through wrap (nil = as is) — a test injects read errors
// there.
func startDatagramServerWrapped(tb testing.TB, handler edns.DNSHandler, cfg *DatagramConfig, wrap func(net.Conn) net.Conn) (client net.Conn, done <-chan struct{}) {
	tb.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	client, err = net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		tb.Fatalf("dial: %v", err)
	}
	srvConn := &datagramTestConn{PacketConn: pc}
	var probe [1]byte
	if _, err := client.Write(probe[:]); err != nil {
		tb.Fatalf("probe: %v", err)
	}
	if _, src, err := pc.ReadFrom(probe[:]); err != nil {
		tb.Fatalf("read probe: %v", err)
	} else if peer, ok := src.(*net.UDPAddr); !ok {
		tb.Fatalf("probe source is %T, want *net.UDPAddr", src)
	} else {
		srvConn.peer.Store(peer)
	}
	var servedConn net.Conn = srvConn
	if wrap != nil {
		servedConn = wrap(srvConn)
	}

	served := make(chan struct{})
	go func() {
		defer close(served)
		ServeDatagrams(servedConn, handler, cfg)
	}()
	tb.Cleanup(func() {
		_ = pc.Close() // fails the server's read — the loop returns
		_ = client.Close()
		<-served
	})
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	return client, served
}

// writeDatagrams sends count framed queries, each as its own datagram.
func writeDatagrams(tb testing.TB, conn net.Conn, count int) {
	tb.Helper()
	for i := 1; i <= count; i++ {
		if _, err := conn.Write(streamQuery(tb, uint16(i), "example.com.")); err != nil {
			tb.Fatalf("write datagram %d: %v", i, err)
		}
	}
}

// readDatagram reads one datagram and unpacks the framed response in it.
func readDatagram(tb testing.TB, conn net.Conn) *dns.Msg {
	tb.Helper()
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		tb.Fatalf("read datagram: %v", err)
	}
	frame := buf[:n]
	resp := new(dns.Msg)
	resp.Data = frame
	if err := resp.Unpack(); err != nil {
		tb.Fatalf("unpack response (frame %d bytes): %v", n, err)
	}
	resp.Data = nil
	return resp
}

// waitForWorkers blocks until n handler calls are running.
func waitForWorkers(tb testing.TB, entered *atomic.Int32, n int) {
	tb.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for int(entered.Load()) < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := int(entered.Load()); got != n {
		tb.Fatalf("%d workers entered, want exactly %d", got, n)
	}
}

// TestServeDatagrams_Query pins the single round trip and the metadata the
// handler sees.
func TestServeDatagrams_Query(t *testing.T) {
	metas := make(chan *edns.RequestMeta, 1)
	handler := streamHandlerFunc(func(req *dns.Msg, meta *edns.RequestMeta) *dns.Msg {
		metas <- meta
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	cfg := testDatagramConfig()
	cfg.Meta = &edns.RequestMeta{Protocol: config.ProtoDTLCP, IsSecure: true, ClientName: "alice"}
	client, _ := startDatagramServer(t, handler, cfg)

	writeDatagrams(t, client, 1)
	if resp := readDatagram(t, client); resp.ID != 1 || !resp.Response {
		t.Fatalf("unexpected response: %s", resp)
	}
	meta := <-metas
	if meta.Protocol != config.ProtoDTLCP || !meta.IsSecure || meta.ClientName != "alice" || !meta.ClientIP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("handler meta = %+v, want secure ProtoDTLCP for alice from 127.0.0.1", meta)
	}
}

// TestServeDatagrams_ConcurrentWorkers pins the worker pool: three queries
// whose handlers wait on each other all complete — a serial loop would hang
// on the first.
func TestServeDatagrams_ConcurrentWorkers(t *testing.T) {
	const queries = 3
	var entered atomic.Int32
	gate := make(chan struct{})
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		if entered.Add(1) == queries {
			close(gate)
		}
		<-gate
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client, _ := startDatagramServer(t, handler, testDatagramConfig())

	writeDatagrams(t, client, queries)
	seen := make(map[uint16]bool, queries)
	for range queries {
		id := readDatagram(t, client).ID
		if id < 1 || id > queries {
			t.Fatalf("response ID = %d out of range", id)
		}
		seen[id] = true
	}
	if len(seen) != queries {
		t.Fatalf("got %d distinct responses, want %d", len(seen), queries)
	}
}

// TestServeDatagrams_SaturationDrops pins the non-blocking admission: with
// every worker slot held, an extra datagram is dropped, not queued — the
// client retransmits.
func TestServeDatagrams_SaturationDrops(t *testing.T) {
	var entered atomic.Int32
	release := make(chan struct{})
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		entered.Add(1)
		<-release
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client, _ := startDatagramServer(t, handler, testDatagramConfig())

	writeDatagrams(t, client, config.DefaultMaxPipe)
	waitForWorkers(t, &entered, config.DefaultMaxPipe)

	// The saturated connection drops this one.
	if _, err := client.Write(streamQuery(t, 999, "extra.example.org.")); err != nil {
		t.Fatalf("write: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)

	seen := make(map[uint16]bool, config.DefaultMaxPipe)
	for range config.DefaultMaxPipe {
		seen[readDatagram(t, client).ID] = true
	}
	if len(seen) != config.DefaultMaxPipe || seen[999] {
		t.Fatalf("responses = %d distinct, extra query answered = %t — want exactly the first %d", len(seen), seen[999], config.DefaultMaxPipe)
	}

	// Slots freed — the connection serves again.
	if _, err := client.Write(streamQuery(t, 500, "again.example.org.")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if resp := readDatagram(t, client); resp.ID != 500 {
		t.Fatalf("response ID = %d, want 500 once the slots freed", resp.ID)
	}
}

// TestServeDatagrams_SlotFreedBeforeWrite pins the slot-release ordering: a
// worker slot is released when the handler returns, not after the response is
// written.  A client frees its own pipeline slot the moment it reads a
// response, so a slot held through the write drops that client's next
// datagram at exactly maxPipe in flight — and the upstream client does not
// retransmit, so the dropped query waits out its whole budget.
func TestServeDatagrams_SlotFreedBeforeWrite(t *testing.T) {
	var served atomic.Int32
	writeGate := make(chan struct{})
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		served.Add(1)
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	cfg := testDatagramConfig()
	cfg.Write = func(conn net.Conn, resp *dns.Msg, framed bool) bool { // every response waits on the gate
		<-writeGate
		return writePlainFrame(conn, resp, framed)
	}
	client, _ := startDatagramServer(t, handler, cfg)
	openGate := sync.OnceFunc(func() { close(writeGate) })
	t.Cleanup(openGate) // a failed assertion must not park the workers ServeDatagrams waits for

	// Fill every slot: the handlers return, the responses stay unwritten.
	writeDatagrams(t, client, config.DefaultMaxPipe)
	waitForWorkers(t, &served, config.DefaultMaxPipe)
	time.Sleep(50 * time.Millisecond) // the handlers return and release their slots

	// The next datagram must find a free slot.
	if _, err := client.Write(streamQuery(t, config.DefaultMaxPipe+1, "extra.example.org.")); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitForWorkers(t, &served, config.DefaultMaxPipe+1)

	openGate()
	for range config.DefaultMaxPipe + 1 {
		readDatagram(t, client)
	}
}

// TestServeDatagrams_MalformedIgnored pins the frame filter: runt, short and
// undecodable datagrams are dropped and the connection keeps serving.
func TestServeDatagrams_MalformedIgnored(t *testing.T) {
	client, _ := startDatagramServer(t, echoHandler(), testDatagramConfig())

	runt := []byte{0x00}
	short := []byte{0x00, 0x10, 0x01} // claims 16 bytes, carries one
	// Every header count set, no section data behind — unlike an all-zero
	// header, which is a valid question-less message.
	garbage := append([]byte{0x00, 12}, bytes.Repeat([]byte{0xFF}, 12)...)
	for _, bad := range [][]byte{runt, short, garbage} {
		if _, err := client.Write(bad); err != nil {
			t.Fatalf("write malformed frame: %v", err)
		}
	}

	writeDatagrams(t, client, 1)
	if resp := readDatagram(t, client); resp.ID != 1 {
		t.Fatalf("response ID = %d, want 1 after the malformed datagrams", resp.ID)
	}
}

// readRawDatagram reads one datagram and returns its raw bytes.
func readRawDatagram(tb testing.TB, conn net.Conn) []byte {
	tb.Helper()
	buf := make([]byte, 1500)
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		tb.Fatalf("set read deadline: %v", err)
	}
	n, err := conn.Read(buf)
	if err != nil {
		tb.Fatalf("read datagram: %v", err)
	}
	return buf[:n]
}

// TestServeDatagrams_BareQueryBareReply pins the RFC 8094 §3.3 framing rule:
// a bare DNS message — "an ordinary application data write", no length
// prefix — is served and answered bare, and the RFC 1035-framed form keeps
// its prefix.  The old prefix-only server silently dropped every bare query,
// silencing every third-party RFC 8094 client.
func TestServeDatagrams_BareQueryBareReply(t *testing.T) {
	client, _ := startDatagramServer(t, echoHandler(), testDatagramConfig())

	frame := streamQuery(t, 7, "bare.example.org.")
	bare := frame[zdnsutil.DNSFramePrefixLen:]

	// Bare query in → bare reply out (the reply mirrors the query): the
	// reply's first two bytes are the DNS message ID (7), not a length
	// prefix, and the whole datagram is one DNS message.
	if _, err := client.Write(bare); err != nil {
		t.Fatalf("write bare query: %v", err)
	}
	reply := readRawDatagram(t, client)
	if len(reply) < zdnsutil.DNSFramePrefixLen+dns.MsgHeaderSize {
		t.Fatalf("bare reply too short: %d bytes", len(reply))
	}
	if got := binary.BigEndian.Uint16(reply); got != 7 {
		t.Fatalf("reply prefix field = %d, want the bare DNS message ID 7 — the bare query was not answered bare", got)
	}
	resp := new(dns.Msg)
	resp.Data = make([]byte, zdnsutil.DNSFramePrefixLen, len(reply)+zdnsutil.DNSFramePrefixLen)
	binary.BigEndian.PutUint16(resp.Data, uint16(len(reply))) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
	resp.Data = append(resp.Data, reply...)
	if err := resp.Unpack(); err != nil {
		t.Fatalf("bare reply unpack failed: %v", err)
	}
	if resp.ID != 7 || !resp.Response {
		t.Fatalf("bare reply = ID %d response=%v, want ID 7 response=true", resp.ID, resp.Response)
	}

	// Framed query in → framed reply out.
	if _, err := client.Write(frame); err != nil {
		t.Fatalf("write framed query: %v", err)
	}
	reply = readRawDatagram(t, client)
	if got := int(binary.BigEndian.Uint16(reply)) + zdnsutil.DNSFramePrefixLen; got != len(reply) {
		t.Fatalf("framed reply prefix = %d for %d bytes, want prefix+2 == len — the framed query was not answered framed", got-zdnsutil.DNSFramePrefixLen, len(reply))
	}
	resp = new(dns.Msg)
	resp.Data = reply
	if err := resp.Unpack(); err != nil {
		t.Fatalf("framed reply unpack failed: %v", err)
	}
	if resp.ID != 7 || !resp.Response {
		t.Fatalf("framed reply = ID %d response=%v, want ID 7 response=true", resp.ID, resp.Response)
	}
}

// TestServeDatagrams_BareQueryIDEqualsLength: the frame test is a heuristic —
// a bare RFC 8094 §3.3 query whose random message ID equals its own length
// minus the 2-byte prefix passes it (1 query in 65536), and its "body" never
// unpacks.  The datagram used to be dropped there, so the client — which does
// not retransmit — waited out its whole budget: a small deterministic fail
// count with a full-timeout max on the dtls load row.  A failed framed read
// falls back to the bare reading.
func TestServeDatagrams_BareQueryIDEqualsLength(t *testing.T) {
	client, _ := startDatagramServer(t, echoHandler(), testDatagramConfig())

	// The ID does not change the packed length: measure, then rebuild with
	// ID = bare length - prefix.
	bareLen := len(streamQuery(t, 1, "collide.example.org.")) - int(zdnsutil.DNSFramePrefixLen)
	wantID := uint16(bareLen - int(zdnsutil.DNSFramePrefixLen)) //nolint:gosec // G115: test message length, protocol-bounded uint16
	bare := streamQuery(t, wantID, "collide.example.org.")[zdnsutil.DNSFramePrefixLen:]
	if int(binary.BigEndian.Uint16(bare))+int(zdnsutil.DNSFramePrefixLen) != len(bare) {
		t.Fatalf("harness sanity: ID %d + prefix must equal the bare length %d", binary.BigEndian.Uint16(bare), len(bare))
	}

	if _, err := client.Write(bare); err != nil {
		t.Fatalf("write bare query: %v", err)
	}
	reply := readRawDatagram(t, client)
	if got := binary.BigEndian.Uint16(reply); got != wantID {
		t.Fatalf("reply leads with %d, want the bare message ID %d", got, wantID)
	}
	resp := new(dns.Msg)
	resp.Data = make([]byte, zdnsutil.DNSFramePrefixLen, len(reply)+zdnsutil.DNSFramePrefixLen)
	binary.BigEndian.PutUint16(resp.Data, uint16(len(reply))) //nolint:gosec // G115: DNS datagram — protocol-bounded uint16
	resp.Data = append(resp.Data, reply...)
	if err := resp.Unpack(); err != nil {
		t.Fatalf("bare reply unpack failed: %v", err)
	}
	if q := resp.Question[0].Header().Name; q != "collide.example.org." {
		t.Fatalf("reply question = %q, want collide.example.org. — the bare query was read as a frame", q)
	}
}

// TestServeDatagrams_IdleTimeout pins the RFC 8094 §3.3 idle close: a silent
// peer ends the loop, freeing its goroutine.
func TestServeDatagrams_IdleTimeout(t *testing.T) {
	cfg := testDatagramConfig()
	cfg.IdleTimeout = 100 * time.Millisecond
	_, done := startDatagramServer(t, echoHandler(), cfg)

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeDatagrams still running 5s after the 100ms idle timeout")
	}
}

// TestServeDatagrams_WriteFailureCloses pins the failed-write path: a write
// hook returning false closes the connection and ends the read loop.
func TestServeDatagrams_WriteFailureCloses(t *testing.T) {
	var writes atomic.Int32
	cfg := testDatagramConfig()
	cfg.Write = func(net.Conn, *dns.Msg, bool) bool {
		writes.Add(1)
		return false
	}
	client, done := startDatagramServer(t, echoHandler(), cfg)

	writeDatagrams(t, client, 1)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeDatagrams still running after a failed write")
	}
	if writes.Load() != 1 {
		t.Fatalf("write hook ran %d times, want once", writes.Load())
	}
}

// BenchmarkServeDatagrams drives one query/response round trip per
// iteration through the production loop over loopback UDP.
func BenchmarkServeDatagrams(b *testing.B) {
	client, _ := startDatagramServer(b, echoHandler(), testDatagramConfig())
	_ = client.SetReadDeadline(time.Time{}) // no per-read deadline for a long run
	frame := streamQuery(b, 1, "bench.example.org.")

	b.ResetTimer()
	for b.Loop() {
		if _, err := client.Write(frame); err != nil {
			b.Fatalf("write: %v", err)
		}
		if resp := readDatagram(b, client); resp.ID != 1 {
			b.Fatalf("response ID = %d, want 1", resp.ID)
		}
	}
}

func (c *scriptedTransientConn) Read(p []byte) (int, error) {
	if !c.failed.Swap(true) {
		return 0, errScriptedTransient
	}
	return c.Conn.Read(p)
}

// TestServeDatagrams_TransientReadRetries: a transient read error that is
// not a timeout neither ends the connection nor spins on it — the loop
// pauses for the retry delay, then reads again and serves the query.
func TestServeDatagrams_TransientReadRetries(t *testing.T) {
	handler := streamHandlerFunc(func(req *dns.Msg, _ *edns.RequestMeta) *dns.Msg {
		return zdnsutil.SetReply(new(dns.Msg), req)
	})
	client, _ := startDatagramServerWrapped(t, handler, testDatagramConfig(), func(c net.Conn) net.Conn {
		return &scriptedTransientConn{Conn: c}
	})

	start := time.Now()
	writeDatagrams(t, client, 1)
	if resp := readDatagram(t, client); resp.ID != 1 || !resp.Response {
		t.Fatalf("unexpected response after the transient error: %s", resp)
	}
	// The first read failed at once; only the retry pause can account for
	// the delay (tolerant of the scheduling before the first read).
	if elapsed := time.Since(start); elapsed < zdnsutil.DefaultReadRetryDelay/2 {
		t.Errorf("served after %v, want at least the %v retry pause", elapsed, zdnsutil.DefaultReadRetryDelay/2)
	}
}

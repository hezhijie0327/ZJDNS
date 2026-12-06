// Stream-loop benchmarks over a loopback TCP pair: the end-to-end
// single-query round trip, and the batched writer against the per-frame
// discipline it replaced.

package shared

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
	"zjdns/config"
)

// benchFrameLen is a representative response frame (2-byte length prefix +
// ~200-byte DNS message).
const benchFrameLen = 202

// BenchmarkServeStream drives one full query/response round trip per
// iteration through the production loop.
func BenchmarkServeStream(b *testing.B) {
	client := startStreamServer(b, echoHandler(), testStreamConfig())
	frame := streamQuery(b, 1, "bench.example.org.")

	b.ResetTimer()
	for b.Loop() {
		if _, err := client.Write(frame); err != nil {
			b.Fatalf("write: %v", err)
		}
		if resp := readStreamFrame(b, client); resp.ID != 1 {
			b.Fatalf("response ID = %d, want 1", resp.ID)
		}
	}
}

// benchWriterPerFrame replicates the pre-batching writer discipline — one
// SetWriteDeadline plus one Write per frame — for the before/after
// comparison against the production writeFrames (BenchmarkStreamWriterBatched).
func benchWriterPerFrame(conn net.Conn, writeCh <-chan writeTask, connCancel context.CancelFunc) {
	for task := range writeCh {
		_ = conn.SetWriteDeadline(time.Now().Add(config.DefaultDNSQueryTimeout))
		if _, err := conn.Write(task.data); err != nil {
			connCancel()
			return
		}
	}
}

// newBenchTCPPair returns a connected loopback TCP pair; the client side
// drains everything it receives.
func newBenchTCPPair(b *testing.B) (server net.Conn, cleanup func()) {
	b.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- conn
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		b.Fatalf("client dial: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, client) }()

	select {
	case server = <-accepted:
	case <-time.After(5 * time.Second):
		_ = client.Close()
		_ = ln.Close()
		b.Fatal("accept timeout")
	}

	return server, func() {
		_ = client.Close()
		_ = server.Close()
		_ = ln.Close()
	}
}

// benchStreamWriter drives one writer discipline with b.N identical heap
// frames (pooled=false — the comparison isolates the write path from the
// buffer pool) through the production writeCh handoff.
func benchStreamWriter(b *testing.B, run func(conn net.Conn, writeCh <-chan writeTask, cancel context.CancelFunc)) {
	server, cleanup := newBenchTCPPair(b)
	defer cleanup()

	frame := make([]byte, benchFrameLen)
	frame[0] = byte(benchFrameLen >> 8) // 2-byte big-endian length prefix
	frame[1] = byte(benchFrameLen)

	writeCh := make(chan writeTask, config.DefaultDOTWriteChannelSize)
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		run(server, writeCh, cancel)
		close(done)
	}()

	task := writeTask{data: frame}
	b.ResetTimer()
	for b.Loop() {
		writeCh <- task
	}
	close(writeCh)
	<-done
}

// BenchmarkStreamWriterPerFrame is the pre-batching baseline: per-frame
// deadline + Write.
func BenchmarkStreamWriterPerFrame(b *testing.B) {
	benchStreamWriter(b, benchWriterPerFrame)
}

// BenchmarkStreamWriterBatched drives the production writeFrames: up to 16
// frames per net.Buffers flush with one write deadline per batch.
func BenchmarkStreamWriterBatched(b *testing.B) {
	benchStreamWriter(b, func(conn net.Conn, writeCh <-chan writeTask, cancel context.CancelFunc) {
		writeFrames(conn, writeCh, "BENCH", nil, cancel)
	})
}

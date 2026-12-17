package plain

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	proxy "zjdns/server/proxy"
	"zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// reuseServer is a loopback TCP DNS authority with a scripted
// connection-reuse behaviour.
type reuseServer struct {
	addr       string
	accepts    atomic.Int32 // connections accepted
	secondHeld bool         // true: keep the connection open but never answer again (the Cloudflare fleet)
}

// startReuseServer starts an authority that answers the FIRST query on every
// connection.  What follows depends on the flags: answering every further
// query, closing on the second one, or holding the connection open silently.
func startReuseServer(t *testing.T, answerRest, secondHeld bool) *reuseServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &reuseServer{addr: ln.Addr().String(), secondHeld: secondHeld}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for i := 0; ; i++ {
					if i == 1 && !answerRest {
						if s.secondHeld {
							_, _ = io.Copy(io.Discard, r) // silent until the client hangs up
						}
						return
					}
					req, ok := readFrame(r)
					if !ok {
						return
					}
					reply := replyFrame(req)
					if _, err := conn.Write(reply); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return s
}

// readFrame reads one RFC 1035 §4.2.2 frame into a fork-style Msg.
func readFrame(r *bufio.Reader) (*dns.Msg, bool) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, false
	}
	line := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(r, line); err != nil {
		return nil, false
	}
	req := new(dns.Msg)
	req.Data = append(make([]byte, 2, 2+len(line)), line...)
	binary.BigEndian.PutUint16(req.Data, uint16(len(line))) //nolint:gosec // G115: DNS length prefix — bounded by the frame read
	if err := req.Unpack(); err != nil {
		return nil, false
	}
	return req, true
}

// replyFrame packs a NOERROR reply echoing req's question — the packed
// fork-style Data, 2-byte prefix included.
func replyFrame(req *dns.Msg) []byte {
	reply := zdnsutil.SetReply(new(dns.Msg), req)
	_ = reply.Pack() // _ = error: an unpacked query always packs
	return reply.Data
}

// newReuseClient builds a pooled Client against addr.
func newReuseClient(t *testing.T) *Client {
	t.Helper()
	c := New(pool.NewConnPool(8, 16, 64), func(*config.UpstreamServer) proxy.Dialer { return nil }, 2*time.Second)
	t.Cleanup(c.Close)
	return c
}

// waitReuseState polls the pool key's classification.
func waitReuseState(t *testing.T, c *Client, addr string, want int32) {
	t.Helper()
	st := c.reuseState(addr)
	deadline := time.Now().Add(2 * time.Second)
	for st.Load() != want {
		if time.Now().After(deadline) {
			t.Fatalf("reuse state = %d, want %d", st.Load(), want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func tcpQuery(t *testing.T, c *Client, addr, name string) time.Duration {
	t.Helper()
	msg := dnsutil.SetQuestion(new(dns.Msg), name, dns.TypeA)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := time.Now()
	resp, err := c.ExecuteTCP(ctx, msg, &config.UpstreamServer{Address: addr, Protocol: config.ProtoTCP})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ExecuteTCP %s: %v", name, err)
	}
	if resp.ID != msg.ID {
		t.Fatalf("response ID = %d, want %d", resp.ID, msg.ID)
	}
	return elapsed
}

// TestExecuteTCP_SecondQueryIgnored pins the no-reuse server: it answers the
// first query on a connection and never a second one.  Every query must still
// be answered promptly — on its own connection — instead of parking on a
// reused pooled one until the idle read timeout (the ~2.5s tail measured
// against the Cloudflare authoritative fleet).
func TestExecuteTCP_SecondQueryIgnored(t *testing.T) {
	s := startReuseServer(t, false, true)
	c := newReuseClient(t)

	if elapsed := tcpQuery(t, c, s.addr, "www.example.com."); elapsed > 500*time.Millisecond {
		t.Fatalf("first query took %v — the background reuse probe delayed it", elapsed)
	}
	// The probe is unanswered by design: the key stays in reuseProbing for
	// the whole probe timeout, and every query in that window is fresh.
	if elapsed := tcpQuery(t, c, s.addr, "api.example.com."); elapsed > 500*time.Millisecond {
		t.Fatalf("second query took %v — it waited on a reused connection the server never answers", elapsed)
	}
	if n := s.accepts.Load(); n != 2 {
		t.Fatalf("connections = %d, want 2 (one per query; the probe rides the first)", n)
	}
}

// TestExecuteTCP_SecondQueryClosed covers the server that closes on the
// second query: the probe fails at once and the key is classified reuseNo —
// the fresh-connection-per-query posture, with no probe afterwards.
func TestExecuteTCP_SecondQueryClosed(t *testing.T) {
	s := startReuseServer(t, false, false)
	c := newReuseClient(t)

	tcpQuery(t, c, s.addr, "www.example.com.")
	waitReuseState(t, c, s.addr, reuseNo)

	tcpQuery(t, c, s.addr, "api.example.com.")
	if n := s.accepts.Load(); n != 2 {
		t.Fatalf("connections = %d, want 2", n)
	}
}

// TestExecuteTCP_ReuseOKTakesPooledPath covers the server that answers every
// query on a connection: the probe classifies the key reuseOK and later
// queries take the pipelined pool — one pooled connection serves them all.
func TestExecuteTCP_ReuseOKTakesPooledPath(t *testing.T) {
	s := startReuseServer(t, true, false)
	c := newReuseClient(t)

	tcpQuery(t, c, s.addr, "www.example.com.")
	waitReuseState(t, c, s.addr, reuseOK)

	tcpQuery(t, c, s.addr, "api.example.com.")
	tcpQuery(t, c, s.addr, "docs.example.com.")
	if n := s.accepts.Load(); n != 2 {
		t.Fatalf("connections = %d, want 2 (first query + probe, then one pooled connection)", n)
	}
}

// TestReuseState_PoolKeyIsolation pins the keying: splitguard and plain
// queries to one address carry separate classifications.
func TestReuseState_PoolKeyIsolation(t *testing.T) {
	c := newReuseClient(t)
	if a, b := c.reuseState("10.0.0.1:53"), c.reuseState("10.0.0.1:53|split"); a == b {
		t.Fatal("pool keys must not share a reuse state")
	}
	if a := c.reuseState("10.0.0.1:53"); a != c.reuseState("10.0.0.1:53") {
		t.Fatal("one pool key must map to one reuse state")
	}
}

// startStallingReuseServer simulates the server that changes behaviour after
// classification: the first connection answers two queries (the fresh query
// plus its reuse probe — classifying the key reuseOK), every later connection
// answers its FIRST query only and then holds silently on a second one — so
// the pooled path's second exchange stalls.
func startStallingReuseServer(t *testing.T) *reuseServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &reuseServer{addr: ln.Addr().String()}
	go func() {
		first := true
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			answerLimit := 1
			if first {
				answerLimit = 2 // fresh query + probe
				first = false
			}
			go func(conn net.Conn, answerLimit int) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for i := 0; ; i++ {
					if i >= answerLimit {
						_, _ = io.Copy(io.Discard, r) // hold silently
						return
					}
					req, ok := readFrame(r)
					if !ok {
						return
					}
					if _, err := conn.Write(replyFrame(req)); err != nil {
						return
					}
				}
			}(conn, answerLimit)
		}
	}()
	return s
}

// TestExecuteTCP_PooledStallDowngrades pins the re-classification: reuseOK
// was one-shot, so a server that stopped answering reused connections left
// every query parked on the stalled pooled conn until its deadline.  Each
// pooled failure now strikes the key; reaching the threshold downgrades
// reuseOK → reuseUnknown so the next fresh answer re-probes the server.
func TestExecuteTCP_PooledStallDowngrades(t *testing.T) {
	s := startStallingReuseServer(t)
	c := newReuseClient(t)

	// Query 1: fresh connection + answered probe → reuseOK.
	tcpQuery(t, c, s.addr, "www.example.com.")
	waitReuseState(t, c, s.addr, reuseOK)

	// Query 2: pooled connection's first exchange is answered.
	tcpQuery(t, c, s.addr, "api.example.com.")

	// Queries 3..: the pooled reuse stalls (server holds on the second
	// query); each failure is a strike.  Once the threshold is reached the
	// classification drops back to unknown.
	for i := range config.DefaultTCPReuseDowngradeAfter {
		msg := dnsutil.SetQuestion(new(dns.Msg), "stall"+strconv.Itoa(i)+".example.com.", dns.TypeA)
		ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
		_, err := c.ExecuteTCP(ctx, msg, &config.UpstreamServer{Address: s.addr, Protocol: config.ProtoTCP})
		cancel()
		if err == nil {
			t.Fatalf("strike %d: expected the pooled stall to fail the query", i+1)
		}
	}
	if st := c.reuseState(s.addr).Load(); st != reuseUnknown {
		t.Fatalf("reuse state after %d pooled failures = %d, want reuseUnknown (downgrade)", config.DefaultTCPReuseDowngradeAfter, st)
	}
}

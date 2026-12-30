package tlcp

import (
	"net"
	"testing"
	"time"
	"zjdns/config"
)

// TestDTLCPListenerAdmissionGate pins the admission-gate fix: the
// dedicated-port DTLCP accept loop admits new clients via try-acquire — a
// full gate drops the datagram (never blocks the read loop, mirroring the
// shared-port rt.admit() semantics), and a released slot is immediately
// reusable.  The pre-fix path called the blocking errgroup.Go directly, so
// a spoofed-source flood froze the whole port for a handshake-timeout
// window per wave.
func TestDTLCPListenerAdmissionGate(t *testing.T) {
	l := newDTLCPListener(nil, nil)

	// Every slot below the cap acquires without blocking.
	for i := range config.DefaultServerGoroutineLimit {
		if !l.tryAdmit() {
			t.Fatalf("slot %d: tryAdmit must succeed below capacity", i)
		}
	}

	// A full gate drops (returns false) instead of blocking: a blocking
	// acquire here would hang the test, which is exactly the regression
	// this pins (the accept loop must never stall on admission).
	if l.tryAdmit() {
		t.Fatal("tryAdmit must fail at capacity — new clients are dropped, not queued")
	}

	// Releasing one slot makes room for exactly one more client.
	l.release()
	if !l.tryAdmit() {
		t.Fatal("tryAdmit must succeed after a release")
	}
	if l.tryAdmit() {
		t.Fatal("tryAdmit must fail again at capacity")
	}
}

// TestHandleDTLCPConnectionsEndsOnClosedSocket pins the sibling datagram
// loops' ReadStop discipline: a closed socket (net.ErrClosed — permanent)
// ends the accept loop instead of retrying at DefaultAcceptRetryDelay
// until ctx cancel.
func TestHandleDTLCPConnectionsEndsOnClosedSocket(t *testing.T) {
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if err := sock.Close(); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	s := &Server{ctx: ctx}
	l := &dtlcpListener{udpConn: sock}
	done := make(chan struct{})
	go func() {
		s.handleDTLCPConnections(l)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("the DTLCP accept loop kept retrying a permanently dead socket — every sibling loop returns via ReadStop")
	}
}

package middleware

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/ipttl"
	"zjdns/server/defense"
	"zjdns/server/transport"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	dnsforkutil "codeberg.org/miekg/dns/dnsutil"
)

type fakeCollectSocket struct {
	id         uint16
	ch         chan connpool.CollectPacket
	feed       connpool.CollectPacket // sent once, then the channel closes (conn death)
	closeDelay time.Duration          // silence between the candidate and the close
	persistent connpool.CollectPacket // if set: fed every 90ms for the socket's lifetime (drift / repeat fixtures)
}

// A scripted DatagramCollect line: AcquireCollect hands back the fake
// socket, Exchange must never run (a conn-death exit must fail closed to
// the TCP upgrade, not fall through to the single-read path).
type fakeCollectLine struct {
	sock *fakeCollectSocket
	hop  *defense.HopGuard
	next int // Exchange fall-through counter
}

func (s *fakeCollectSocket) NextID() uint16 { s.id++; return s.id }

func (s *fakeCollectSocket) ExchangeCollect(ctx context.Context, payload []byte, matchKey connpool.MatchKey) (<-chan connpool.CollectPacket, error) {
	s.ch = make(chan connpool.CollectPacket, 8)
	feed, delay, persistent := s.feed, s.closeDelay, s.persistent
	// The query's tracking ID rides the wire (payload[2:4] after the 2-byte
	// frame prefix) — persistent feeds patch each copy so the round's
	// candidate matches the round's registration.
	trackingID := uint16(0) //nolint:gosec // G115: wire ID — protocol-bounded uint16
	if len(payload) >= 4 {
		trackingID = uint16(payload[2])<<8 | uint16(payload[3]) //nolint:gosec // G115: wire ID — protocol-bounded uint16
	}
	patchID := func(p connpool.CollectPacket) connpool.CollectPacket {
		if trackingID != 0 && len(p.Data) >= 4 {
			buf := make([]byte, len(p.Data))
			copy(buf, p.Data)
			buf[2], buf[3] = byte(trackingID>>8), byte(trackingID) //nolint:gosec // G115: wire ID — protocol-bounded uint16
			p.Data = buf
		}
		return p
	}
	go func() { // launched after the assignment — the closure never races s.ch
		if persistent.Data != nil {
			// ONE packet per collect round, at +90ms — the clean-link shape
			// (a sole remote-authority candidate; the upstream never
			// repeats).  The sleep BEFORE the send keeps exactly one packet
			// inside the round's window.
			time.Sleep(90 * time.Millisecond)
			select {
			case s.ch <- patchID(persistent):
			case <-ctx.Done():
			}
			return
		}
		s.ch <- feed
		if delay > 0 {
			time.Sleep(delay) // the candidate outlives the window before the conn dies
		}
		close(s.ch)
	}()
	return s.ch, nil
}

func (s *fakeCollectSocket) ReleaseCollect(matchKey connpool.MatchKey) {}

func (s *fakeCollectSocket) WriteQuery(payload []byte) error { return nil }

func (s *fakeCollectSocket) Capture() *ipttl.Capture { return nil }

func (s *fakeCollectSocket) IsDead() bool { return false }

func (f *fakeCollectLine) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	f.next++
	return nil, errors.New("single-read fall-through must not run for a conn-death exit")
}

func (f *fakeCollectLine) AcquireCollect(ctx context.Context, server *config.UpstreamServer) (transport.CollectSocket, error) {
	return f.sock, nil
}

func (f *fakeCollectLine) EvictDead(transport.CollectSocket) {}

func (f *fakeCollectLine) HopGuard() *defense.HopGuard { return f.hop }

func (f *fakeCollectLine) WarnCaptureUnavailable(string) {}

// collectTestQuery builds an A query and a spoofguard-collect candidate
// response (one A answer — below the AN>=2/NS>0/AD=1 fast-accept bar).  The
// fork's Pack fills m.Data with the 2-byte length prefix included, the form
// processPacket reads.
func collectTestQuery(t *testing.T, trackingID uint16) (query *dns.Msg, candidate connpool.CollectPacket) {
	t.Helper()
	query = dnsforkutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	query.UDPSize = 4096

	resp := zdnsutil.SetReply(new(dns.Msg), query)
	resp.ID = trackingID
	resp.Answer = []dns.RR{&dns.A{
		Hdr:  dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr("192.0.2.1"),
	}}
	resp.Extra = append(resp.Extra, &dns.OPT{Hdr: dns.Header{Name: "."}})
	resp.Data = make([]byte, 0, 512)
	if err := resp.Pack(); err != nil {
		t.Fatalf("pack candidate: %v", err)
	}
	return query, connpool.CollectPacket{Data: resp.Data, TTL: 52, Release: func() {}}
}

// A conn death (collectCh closed) right after a lone candidate arrived must
// NOT serve that candidate: the live path serves only after the silence
// window, so a candidate that arrived inside the window has seen no
// corroboration — the injector that forged it can kill the socket (forged
// ICMP) and win instantly otherwise (§5 abnormal-exit downgrade).  The
// conn-death exit must fail closed (ErrCollectClosed → TCP upgrade).
func TestCollectConnDeathInsideWindowFailsClosed(t *testing.T) {
	sock := &fakeCollectSocket{}
	line := &fakeCollectLine{sock: sock}
	m := NewCollectGuard(line, line, 2*time.Second)
	server := &config.UpstreamServer{Protocol: config.ProtoUDP}
	server.Defense = []string{config.DefenseSpoofguard}

	query, candidate := collectTestQuery(t, 1)
	sock.feed = candidate // conn dies right after: the candidate was inside the window

	resp, err := m.executeCollect(context.Background(), query, server)
	if err == nil || !errors.Is(err, ErrCollectClosed) {
		t.Fatalf("conn-death inside the window served the un-windowed candidate: resp=%v err=%v", resp != nil, err)
	}
	if line.next != 0 {
		t.Fatal("conn-death exit must surface to the fallback (TCP), not the single-read path")
	}
}

// A candidate that has already outlived the silence window is serveable on
// conn death — the live path would have served it at the window poll, and
// the gate must not turn a fully-windowed candidate into a TCP fallback.
func TestCollectConnDeathAfterWindowServes(t *testing.T) {
	sock := &fakeCollectSocket{}
	line := &fakeCollectLine{sock: sock}
	m := NewCollectGuard(line, line, 2*time.Second)
	server := &config.UpstreamServer{Protocol: config.ProtoUDP}
	server.Defense = []string{config.DefenseSpoofguard}

	query, candidate := collectTestQuery(t, 1)
	sock.feed = candidate
	sock.closeDelay = config.DefaultSpoofguardSingleWindow + 100*time.Millisecond

	resp, err := m.executeCollect(context.Background(), query, server)
	if err != nil {
		t.Fatalf("a windowed candidate must serve on conn death, got: %v", err)
	}
	if resp == nil {
		t.Fatal("windowed conn-death serve returned no message")
	}
}

// hopDriftFixture arms a hopguard baseline (32 corroborated samples at TTL
// 52 — the direct-Feed arming the unit tests use) and hands back a collect
// line whose socket feeds EDNS candidates at TTL 100: the real upstream
// rerouted (anycast PoP change) and every datagram now lands outside the
// baseline's ±2 window.
func hopDriftFixture(t *testing.T, address string) (*fakeCollectLine, *fakeCollectSocket, *config.UpstreamServer) {
	t.Helper()
	hop := defense.NewHopGuard()
	for range 32 {
		hop.Feed(address, 52)
	}
	if !hop.Confident(address) {
		t.Fatal("fixture: baseline must be confident after 32 corroborated samples")
	}
	sock := &fakeCollectSocket{}
	line := &fakeCollectLine{sock: sock, hop: hop}
	server := &config.UpstreamServer{Address: address, Protocol: config.ProtoUDP}
	server.Defense = []string{config.DefenseHopguard}
	return line, sock, server
}

// TestCollectHopDriftSurfacesFast pins the TTL-drift stall fix: with an
// armed hopguard baseline and candidates whose TTL drifted out of it, every
// round is hop-rejected — the collect must surface a fallback-surfacing
// verdict as soon as the retransmit budget exhausts (the TCP fallback
// answers the client) instead of burning the whole budget, and must NEVER
// fall through to the single-read path (the one verdict that still reached
// it — the last exit the collect header's fail-closed rule allowed).
func TestCollectHopDriftSurfacesFast(t *testing.T) {
	line, _, server := hopDriftFixture(t, "8.8.8.8:53")
	m := NewCollectGuard(line, line, 5*time.Second)

	query, candidate := collectTestQuery(t, 1)
	candidate.TTL = 100 // drifted: outside the armed {52±2} window
	line.sock.persistent = candidate

	start := time.Now()
	_, err := m.Exchange(context.Background(), &transport.Query{Msg: query, Server: server})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("all-rejected rounds must surface a verdict, never serve a datagram that passed no gate")
	}
	if line.next != 0 {
		t.Fatal("the no-candidate exit must surface to the fallback (TCP), not the single-read path")
	}
	if elapsed >= 4*time.Second {
		t.Fatalf("TTL drift kept the query for %v (budget 5s) — the early exit did not fire", elapsed)
	}
}

// TestCleanTrafficArmsHopguard pins the clean-learning path: a clean link
// (one EDNS candidate per query, arriving past the remote-RTT threshold —
// the remote-authority shape) must be able to arm the hopguard baseline
// through the collect serve path alone.  The corroboration-tightening fix
// closed the injection feed gates so hard that NO clean path reached arming
// (zero Feeds on a no-loss upstream): armed fast-accept stayed unreachable
// and every A/AAAA query paid the silence window for the life of the
// deployment, while hopguard enforcement never engaged for the GFW shape.
func TestCleanTrafficArmsHopguard(t *testing.T) {
	hop := defense.NewHopGuard()
	sock := &fakeCollectSocket{}
	line := &fakeCollectLine{sock: sock, hop: hop}
	m := NewCollectGuard(line, line, 2*time.Second)
	server := &config.UpstreamServer{Address: "8.8.8.8:53", Protocol: config.ProtoUDP}
	server.Defense = []string{config.DefenseHopguard, config.DefenseSpoofguard}

	query, candidate := collectTestQuery(t, 1)
	line.sock.persistent = candidate // one EDNS candidate per round, at +90ms

	rounds := 36 // 32 to arm + margin over the 90ms-serve-per-round cadence
	for i := range rounds {
		if _, err := m.executeCollect(context.Background(), query, server); err != nil {
			t.Fatalf("round %d: clean traffic must serve: %v", i, err)
		}
		if hop.Confident(server.Address) {
			return
		}
	}
	t.Fatalf("clean traffic never armed the baseline after %d corroborated single-candidate rounds", rounds)
}

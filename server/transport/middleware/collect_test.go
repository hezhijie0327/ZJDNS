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
}

// A scripted DatagramCollect line: AcquireCollect hands back the fake
// socket, Exchange must never run (a conn-death exit must fail closed to
// the TCP upgrade, not fall through to the single-read path).
type fakeCollectLine struct {
	sock *fakeCollectSocket
	next int // Exchange fall-through counter
}

func (s *fakeCollectSocket) NextID() uint16 { s.id++; return s.id }

func (s *fakeCollectSocket) ExchangeCollect(ctx context.Context, payload []byte, matchKey connpool.MatchKey) (<-chan connpool.CollectPacket, error) {
	s.ch = make(chan connpool.CollectPacket, 8)
	feed, delay := s.feed, s.closeDelay
	go func() { // launched after the assignment — the closure never races s.ch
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

func (f *fakeCollectLine) HopGuard() *defense.HopGuard { return nil }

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

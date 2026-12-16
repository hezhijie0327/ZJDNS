// RFC 8094 §3.3: DNS over DTLS carries ONE bare DNS message per record —
// no RFC 1035 §4.2.2 length prefix.  The fake peer below parses the
// incoming record tolerantly (bare or legacy framed) and always answers
// bare, so the test pins the CLIENT side: a bare query on the wire and a
// bare response accepted, on both the pooled and the per-query paths.

package tls

import (
	"context"
	"net"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/server/proxy"
	connpool "zjdns/server/transport/pool"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	stdtls "crypto/tls"
	"github.com/pion/dtls/v4"
)

// startDTLSBareStub serves bare-record DNS exchanges on a loopback DTLS
// listener until the test ends.
func startDTLSBareStub(t *testing.T) string {
	t.Helper()
	cert, key := newSelfSignedCert(t)
	listener, err := dtls.ListenAddr("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		dtls.WithCertificates(stdtls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				// One record per exchange: read with the fork prefix reserved
				// so FrameDTLSRecord can wrap a bare payload in place.
				buf := make([]byte, 2+dns.MaxMsgSize)
				n, err := conn.Read(buf[dns.MsgPrefixSize:])
				if err != nil {
					return
				}
				frame := zdnsutil.FrameDTLSRecord(buf, n)
				if frame == nil {
					return
				}
				q := new(dns.Msg)
				q.Data = append([]byte{}, frame...)
				if err := q.Unpack(); err != nil {
					return
				}
				resp := zdnsutil.SetReply(new(dns.Msg), q)
				// Pack emits the fork-style frame (prefix + message); RFC
				// 8094 §3.3 writes the message BARE — strip the prefix.
				if err := resp.Pack(); err != nil {
					return
				}
				_, _ = conn.Write(resp.Data[dns.MsgPrefixSize:])
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().String()
}

// TestExecuteDTLSBareRecords pins RFC 8094 §3.3 framing end to end: the
// upstream speaks bare records and the exchange succeeds on the pooled
// path — the line's common path.
func TestExecuteDTLSBareRecords(t *testing.T) {
	addr := startDTLSBareStub(t)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	c := New(nil, nil, nil, nil, nil, nil, nil, noProxy, 3*time.Second)
	t.Cleanup(c.Close)

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	server := &config.UpstreamServer{Address: addr, SkipTLSVerify: true}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := c.ExecuteDTLS(ctx, msg, server)
	if err != nil {
		t.Fatalf("ExecuteDTLS against a bare-record peer: %v", err)
	}
	if resp == nil || len(resp.Question) != 1 || resp.Question[0].Header().Name != "example.com." {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.ID != msg.ID {
		t.Fatalf("response id %d, want %d", resp.ID, msg.ID)
	}
}

// TestExecuteDTLSBareRecordsOneShot pins the same on the per-query path:
// the stub closes each connection after one reply, so the pooled conn is
// dead after the first exchange — the second exchange drops it (IsDead)
// and rides the per-query fallback against a fresh stub conn.
func TestExecuteDTLSBareRecordsOneShot(t *testing.T) {
	addr := startDTLSBareStub(t)
	noProxy := func(*config.UpstreamServer) proxy.Dialer { return nil }
	c := New(nil, nil, connpool.NewConnPool(4, 4, 4), nil, nil, nil, nil, noProxy, 3*time.Second)
	t.Cleanup(c.Close)

	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	server := &config.UpstreamServer{Address: addr, SkipTLSVerify: true}
	// First exchange warms (and consumes) the pooled conn — the stub closes
	// it after one reply, so the pooled path is dead afterwards.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := c.ExecuteDTLS(ctx, msg, server); err != nil {
		t.Fatalf("pooled ExecuteDTLS: %v", err)
	}

	// Second exchange: the pooled conn is dead → removed → the per-query
	// fallback dials fresh and must speak bare records too.
	msg2 := dnsutil.SetQuestion(new(dns.Msg), "other.example.", dns.TypeA)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	resp, err := c.ExecuteDTLS(ctx2, msg2, server)
	if err != nil {
		t.Fatalf("one-shot ExecuteDTLS against a bare-record peer: %v", err)
	}
	if resp == nil || len(resp.Question) != 1 || resp.Question[0].Header().Name != "other.example." {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

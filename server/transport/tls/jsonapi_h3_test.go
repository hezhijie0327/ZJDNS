package tls

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
	"zjdns/config"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// newJSONAPIH3Server serves the JSON API over HTTP/3 on a loopback UDP
// port, with the test certificate httptest issues for 127.0.0.1 — the same
// rig shape as the odoh package's newODoHH3Server.
func newJSONAPIH3Server(t *testing.T, h http.Handler) string {
	t.Helper()
	certSrc := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certSrc.Close)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: pc}
	listener, err := transport.ListenEarly(&tls.Config{
		Certificates: certSrc.TLS.Certificates,
		NextProtos:   config.NextProtoDOH3,
	}, &quic.Config{MaxIdleTimeout: 10 * time.Second})
	if err != nil {
		_ = transport.Close()
		_ = pc.Close()
		t.Fatal(err)
	}
	srv := &http3.Server{Handler: h}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { _ = srv.ServeQUICConn(conn) }()
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
		_ = transport.Close()
		<-done
	})
	return pc.LocalAddr().String()
}

// TestExecuteJSONAPIHTTP3 pins the json3 line end to end: the JSON GET
// (Accept: application/dns-json, name/type parameters) rides HTTP/3 with
// the 0-RTT method, and the decoded document round-trips into a response
// message with the query's ID restored.
func TestExecuteJSONAPIHTTP3(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if accept := r.Header.Get("Accept"); accept != config.MimeTypeDNSJSON {
			t.Errorf("Accept = %q, want %q", accept, config.MimeTypeDNSJSON)
		}
		if name := r.URL.Query().Get("name"); name != "example.com." {
			t.Errorf("name = %q, want example.com.", name)
		}
		if typ := r.URL.Query().Get("type"); typ != "1" {
			t.Errorf("type = %q, want 1", typ)
		}
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[{"name":"example.com.","type":1,"TTL":300,"data":"192.0.2.1"}]}`))
	})
	addr := newJSONAPIH3Server(t, h)

	base := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true}}
	c := New(base, base, nil, nil, nil, nil, nil, nil, 5*time.Second)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	resp, err := c.ExecuteJSONAPIHTTP3(context.Background(), msg,
		&config.UpstreamServer{Address: "https://" + addr + "/dns-query", Protocol: config.ProtoJSON3, SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ExecuteJSONAPIHTTP3: %v", err)
	}
	if resp.ID != msg.ID || !resp.Response || resp.Rcode != dns.RcodeSuccess || !resp.AuthenticatedData {
		t.Errorf("header: id=%d/%d response=%t rcode=%d ad=%t", resp.ID, msg.ID, resp.Response, resp.Rcode, resp.AuthenticatedData)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer records = %d, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.Addr.String() != "192.0.2.1" || a.Header().TTL != 300 {
		t.Errorf("A record = %#v", resp.Answer[0])
	}
}

package tlcp

import (
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	proxy "zjdns/server/proxy"

	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// resetOnceListener resets (SO_LINGER 0 → RST) the FIRST accepted
// connection before any byte is read — a transient transport failure the
// line must survive — then passes every later connection through.
type resetOnceListener struct {
	net.Listener
	once sync.Once
}

func (l *resetOnceListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.once.Do(func() {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
	})
	return c, nil
}

// newJSONTLCPTestServer serves the JSON API over HTTP-on-TLCP on a
// loopback port with a freshly minted self-signed SM2 certificate pair
// (the GB/T 38636 dual-certificate profile: signing + encryption), the
// same minting shape as server/protocol/tlcp's certs.go.
func newJSONTLCPTestServer(t *testing.T, h http.Handler) string {
	return newJSONTLCPTestServerOn(t, h, nil)
}

// newJSONTLCPTestServerOn is newJSONTLCPTestServer with a caller-supplied
// listener (nil = a fresh loopback listener) — the reset-once test wraps it.
func newJSONTLCPTestServerOn(t *testing.T, h http.Handler, ln net.Listener) string {
	t.Helper()
	caKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &smx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zjdns json-tlcp test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              smx509.KeyUsageDigitalSignature | smx509.KeyUsageCertSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := smx509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := smx509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	mint := func(key *sm2.PrivateKey, serial int64, ku smx509.KeyUsage) []byte {
		tmpl := &smx509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     ku,
			ExtKeyUsage:  []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := smx509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	signCert := tlcp.Certificate{Certificate: [][]byte{mint(signKey, 2, smx509.KeyUsageDigitalSignature)}, PrivateKey: signKey}
	encCert := tlcp.Certificate{Certificate: [][]byte{mint(encKey, 3, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment)}, PrivateKey: encKey}

	fresh, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ln == nil {
		ln = fresh
	}
	tlcpCfg := &tlcp.Config{
		Certificates: []tlcp.Certificate{signCert, encCert},
		NextProtos:   config.NextProtoHTTPTLCP,
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tlcp.NewListener(ln, tlcpCfg))
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// TestExecuteJSONTLCP pins the json-tlcp line end to end: the JSON GET
// (Accept: application/dns-json, name/type parameters) rides the TLCP
// record layer, and the decoded document round-trips into a response
// message with the query's ID restored.
func TestExecuteJSONTLCP(t *testing.T) {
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
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[{"name":"example.com.","type":1,"TTL":120,"data":"192.0.2.1"}]}`))
	})
	addr := newJSONTLCPTestServer(t, h)

	c := New(func(*config.UpstreamServer) proxy.Dialer { return nil }, 5*time.Second)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	resp, err := c.ExecuteJSONTLCP(context.Background(), msg,
		&config.UpstreamServer{Address: "https://" + addr + "/dns-query", Protocol: config.ProtoJSONTLCP, SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ExecuteJSONTLCP: %v", err)
	}
	if resp.ID != msg.ID || !resp.Response || resp.Rcode != dns.RcodeSuccess {
		t.Errorf("header: id=%d/%d response=%t rcode=%d", resp.ID, msg.ID, resp.Response, resp.Rcode)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("answer records = %d, want 1", len(resp.Answer))
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || a.Addr.String() != "192.0.2.1" || a.Header().TTL != 120 {
		t.Errorf("A record = %#v", resp.Answer[0])
	}
}

// TestExecuteJSONTLCPRetriesTransientReset: the json-tlcp line retries a
// transient transport failure with a rebuilt client, like its json and
// json3 siblings (doHTTPSWithRetry / doH3WithRetry) — the TLCP handshake
// is retransmission-heavy, so a single reset must not fail the query.
func TestExecuteJSONTLCPRetriesTransientReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := newJSONTLCPTestServerOn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", config.MimeTypeDNSJSON)
		_, _ = w.Write([]byte(`{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,` +
			`"Question":[{"name":"example.com.","type":1}],` +
			`"Answer":[{"name":"example.com.","type":1,"TTL":120,"data":"192.0.2.1"}]}`))
	}), &resetOnceListener{Listener: ln})

	c := New(func(*config.UpstreamServer) proxy.Dialer { return nil }, 5*time.Second)
	msg := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)
	resp, err := c.ExecuteJSONTLCP(context.Background(), msg,
		&config.UpstreamServer{Address: "https://" + addr + "/dns-query", Protocol: config.ProtoJSONTLCP, SkipTLSVerify: true})
	if err != nil {
		t.Fatalf("ExecuteJSONTLCP: %v — a transient reset must be retried, not surfaced", err)
	}
	if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("resp rcode=%d answers=%d, want success with one A", resp.Rcode, len(resp.Answer))
	}
}

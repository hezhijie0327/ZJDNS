// Outbound mTLS over TLCP e2e (GB/T 38636-2020 §6.4.5.5): an upstream
// demanding the §6.4.5.7 dual client certificate is satisfied by the
// upstreams[].client_cert sign/enc pair; a client without one is refused.

package tlcp

import (
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	proxy "zjdns/server/proxy"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"gitee.com/Trisia/gotlcp/dtlcp"
	"gitee.com/Trisia/gotlcp/tlcp"
	"github.com/emmansun/gmsm/sm2"
	"github.com/emmansun/gmsm/smx509"
)

// readFull reads exactly len(buf) bytes (io.ReadFull with a stable name for
// the framed server loop below).
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// writeSM2Pair writes one cert/key pair as PEM (PKCS #8 — the form
// tlcp.LoadX509KeyPair parses) and returns the paths.
func writeSM2Pair(t *testing.T, dir, base string, der []byte, key *sm2.PrivateKey) (certPath, keyPath string) {
	t.Helper()
	certFile := filepath.Join(dir, base+".pem")
	keyFile := filepath.Join(dir, base+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", certFile, err)
	}
	keyDER, err := smx509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal %s key: %v", base, err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write %s: %v", keyFile, err)
	}
	return certFile, keyFile
}

func TestUpstreamTLCPMutualAuth(t *testing.T) {
	// CA + server dual pair + client dual pair, all SM2 under one CA.
	caKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &smx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tlcp-mtls-test-ca"},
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
	mint := func(key *sm2.PrivateKey, serial int64, ku smx509.KeyUsage, eku []smx509.ExtKeyUsage) []byte {
		tmpl := &smx509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     ku,
			ExtKeyUsage:  eku,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := smx509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	signKey, _ := sm2.GenerateKey(rand.Reader)
	encKey, _ := sm2.GenerateKey(rand.Reader)
	serverCerts := []tlcp.Certificate{
		{Certificate: [][]byte{mint(signKey, 2, smx509.KeyUsageDigitalSignature, []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth})}, PrivateKey: signKey},
		{Certificate: [][]byte{mint(encKey, 3, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment, []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth})}, PrivateKey: encKey},
	}

	dir := t.TempDir()
	cliSignKey, _ := sm2.GenerateKey(rand.Reader)
	cliEncKey, _ := sm2.GenerateKey(rand.Reader)
	signCertFile, signKeyFile := writeSM2Pair(t, dir, "client-sign",
		mint(cliSignKey, 4, smx509.KeyUsageDigitalSignature, []smx509.ExtKeyUsage{smx509.ExtKeyUsageClientAuth}), cliSignKey)
	encCertFile, encKeyFile := writeSM2Pair(t, dir, "client-enc",
		mint(cliEncKey, 5, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment, []smx509.ExtKeyUsage{smx509.ExtKeyUsageClientAuth}), cliEncKey)

	// Server: one framed query answered, RequireAndVerifyClientCert against
	// the CA — the §6.4.5.7 client dual certificate must verify.
	srvCfg := &tlcp.Config{
		Certificates: serverCerts,
		NextProtos:   config.NextProtoDOT,
		ClientAuth:   tlcp.RequireAndVerifyClientCert,
		ClientCAs:    func() *smx509.CertPool { p := smx509.NewCertPool(); p.AddCert(caCert); return p }(),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := tlcp.NewListener(ln, srvCfg).Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		prefix := make([]byte, 2)
		if _, err := readFull(conn, prefix); err != nil {
			return
		}
		n := int(prefix[0])<<8 | int(prefix[1])
		payload := make([]byte, n)
		if _, err := readFull(conn, payload); err != nil {
			return
		}
		var q dns.Msg
		q.Data = append([]byte{0, 0}, payload...)
		if err := q.Unpack(); err != nil {
			return
		}
		resp := zdnsutil.SetReply(new(dns.Msg), &q)
		if err := resp.Pack(); err != nil {
			return
		}
		wire := resp.Data[dns.MsgPrefixSize:]
		out := make([]byte, 2+len(wire))
		out[0], out[1] = byte(len(wire)>>8), byte(len(wire)) //nolint:gosec // G115: DNS messages are capped well below 64KiB
		copy(out[2:], wire)
		_, _ = conn.Write(out)
	}()

	c := New(func(*config.UpstreamServer) proxy.Dialer { return nil }, 5*time.Second)
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client dual certificate satisfies the upstream", func(t *testing.T) {
		upstream := &config.UpstreamServer{
			Address:       ln.Addr().String(),
			Protocol:      config.ProtoTLCP,
			ServerName:    "127.0.0.1",
			SkipTLSVerify: true,
			ClientCert: &config.ClientCertSettings{
				SignCertFile: signCertFile,
				SignKeyFile:  signKeyFile,
				EncCertFile:  encCertFile,
				EncKeyFile:   encKeyFile,
			},
		}
		if _, err := c.ExecuteTLCP(context.Background(), query, upstream); err != nil {
			t.Fatalf("TLCP exchange with client dual certificate failed: %v", err)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		// A fresh listener with the SAME full server handler: gotlcp itself
		// aborts the handshake when the client answers the
		// CertificateRequest with an empty chain — the exchange must fail,
		// not hang.  A bounded ctx keeps a misbehaving peer from pinning
		// the caller forever.
		ln2, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln2.Close() })
		srvErr := make(chan error, 4)
		go func() {
			// ExecuteTLCP dials twice on a failed pooled attempt (pool dial +
			// non-pooled fallback) — accept in a loop until the listener
			// closes, and close every conn: an open socket never sends the
			// FIN the client's next read needs.
			for {
				conn, aerr := tlcp.NewListener(ln2, srvCfg).Accept()
				if aerr != nil {
					srvErr <- aerr
					return
				}
				// The lazy-handshake conn MUST be closed on every path: an
				// open socket never sends the FIN the client's next read
				// needs.  The lazy handshake aborts on the empty client
				// chain at the first read.
				func() {
					defer func() { _ = conn.Close() }()
					prefix := make([]byte, 2)
					if _, rerr := readFull(conn, prefix); rerr != nil {
						srvErr <- rerr
						return
					}
					srvErr <- nil
				}()
			}
		}()
		upstream := &config.UpstreamServer{
			Address:       ln2.Addr().String(),
			Protocol:      config.ProtoTLCP,
			ServerName:    "127.0.0.1",
			SkipTLSVerify: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Dump the ExecuteTLCP call chain if it is still running after 3s —
		// the abort should arrive in ~0.01s.
		done := make(chan error, 1)
		go func() {
			_, ex := c.ExecuteTLCP(ctx, query, upstream)
			done <- ex
		}()
		select {
		case ex := <-done:
			if ex == nil {
				t.Fatal("TLCP exchange without a client certificate accepted by a RequireAndVerifyClientCert upstream")
			}
			t.Logf("exchange failed as expected: %v", ex)
			return
		case <-time.After(3 * time.Second):
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			t.Logf("=== ExecuteTLCP still running after 3s, stacks:\n%s", buf[:n])
			ex := <-done
			if ex == nil {
				t.Fatal("TLCP exchange without a client certificate accepted")
			}
			t.Logf("eventually failed: %v", ex)
		}
	})
}

// TestUpstreamDTLCPMutualAuth pins the DTLCP twin of the TLCP mutual-auth
// e2e: the datagram variant demands the same §6.4.5.7 dual client
// certificate, and the upstreams[].client_cert pair satisfies it.
func TestUpstreamDTLCPMutualAuth(t *testing.T) {
	caKey, err := sm2.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &smx509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dtlcp-mtls-test-ca"},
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
	mint := func(key *sm2.PrivateKey, serial int64, ku smx509.KeyUsage, eku []smx509.ExtKeyUsage) []byte {
		tmpl := &smx509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "127.0.0.1"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     ku,
			ExtKeyUsage:  eku,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := smx509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	signKey, _ := sm2.GenerateKey(rand.Reader)
	encKey, _ := sm2.GenerateKey(rand.Reader)
	cookie := make([]byte, 32)
	if _, err := rand.Read(cookie); err != nil {
		t.Fatal(err)
	}
	srvCfg := &dtlcp.Config{
		Certificates: []dtlcp.Certificate{
			{Certificate: [][]byte{mint(signKey, 2, smx509.KeyUsageDigitalSignature, []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth})}, PrivateKey: signKey},
			{Certificate: [][]byte{mint(encKey, 3, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment, []smx509.ExtKeyUsage{smx509.ExtKeyUsageServerAuth})}, PrivateKey: encKey},
		},
		NextProtos:   config.NextProtoDOT,
		CookieSecret: cookie,
		ClientAuth:   dtlcp.RequireAndVerifyClientCert,
		ClientCAs:    func() *smx509.CertPool { p := smx509.NewCertPool(); p.AddCert(caCert); return p }(),
	}

	dir := t.TempDir()
	cliSignKey, _ := sm2.GenerateKey(rand.Reader)
	cliEncKey, _ := sm2.GenerateKey(rand.Reader)
	signCertFile, signKeyFile := writeSM2Pair(t, dir, "dtlcp-client-sign",
		mint(cliSignKey, 4, smx509.KeyUsageDigitalSignature, []smx509.ExtKeyUsage{smx509.ExtKeyUsageClientAuth}), cliSignKey)
	encCertFile, encKeyFile := writeSM2Pair(t, dir, "dtlcp-client-enc",
		mint(cliEncKey, 5, smx509.KeyUsageKeyEncipherment|smx509.KeyUsageDataEncipherment, []smx509.ExtKeyUsage{smx509.ExtKeyUsageClientAuth}), cliEncKey)

	listener, err := dtlcp.Listen("udp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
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
				if err := resp.Pack(); err != nil {
					return
				}
				_, _ = conn.Write(resp.Data[dns.MsgPrefixSize:])
			}()
		}
	}()

	c := New(func(*config.UpstreamServer) proxy.Dialer { return nil }, 5*time.Second)
	query := dnsutil.SetQuestion(new(dns.Msg), "example.com.", dns.TypeA)

	t.Run("client dual certificate satisfies the upstream", func(t *testing.T) {
		upstream := &config.UpstreamServer{
			Address:       listener.Addr().String(),
			Protocol:      config.ProtoDTLCP,
			ServerName:    "127.0.0.1",
			SkipTLSVerify: true,
			ClientCert: &config.ClientCertSettings{
				SignCertFile: signCertFile,
				SignKeyFile:  signKeyFile,
				EncCertFile:  encCertFile,
				EncKeyFile:   encKeyFile,
			},
		}
		resp, err := c.ExecuteDTLCP(context.Background(), query, upstream)
		if err != nil {
			t.Fatalf("DTLCP exchange with client dual certificate failed: %v", err)
		}
		if resp.Rcode != dns.RcodeSuccess {
			t.Fatalf("rcode = %d", resp.Rcode)
		}
	})

	t.Run("no client certificate is refused", func(t *testing.T) {
		upstream := &config.UpstreamServer{
			Address:       listener.Addr().String(),
			Protocol:      config.ProtoDTLCP,
			ServerName:    "127.0.0.1",
			SkipTLSVerify: true,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := c.ExecuteDTLCP(ctx, query, upstream); err == nil {
			t.Fatal("DTLCP exchange without a client certificate accepted")
		}
	})
}

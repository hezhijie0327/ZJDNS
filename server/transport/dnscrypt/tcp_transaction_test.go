package dnscrypt

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
	"zjdns/config"

	"codeberg.org/miekg/dns"
)

// framedTCPTracker is a raw TCP listener speaking the 2-byte framed
// DNSCrypt-over-TCP shape.  It answers framed plain-DNS certificate queries
// (identified by size — the §11.3 padded cert query is ≥ 2000 bytes) and
// replies to anything else with a framed garbage blob, which fails response
// decryption.  It tracks connections and frames per connection so the tests
// can pin the §5.4.4 contract: every TCP connection carries exactly one
// transaction.
type framedTCPTracker struct {
	ln net.Listener

	mu           sync.Mutex
	conns        int
	frames       int
	framesPerCpn []int
	answer       []dns.RR
}

func startFramedTCPTracker(t *testing.T, answer []dns.RR) *framedTCPTracker {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tr := &framedTCPTracker{ln: ln, answer: answer}
	go tr.serve()
	return tr
}

func (tr *framedTCPTracker) addr() string { return tr.ln.Addr().String() }

func (tr *framedTCPTracker) stats() (conns, frames int, framesPerConn []int) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.conns, tr.frames, append([]int(nil), tr.framesPerCpn...)
}

func (tr *framedTCPTracker) serve() {
	for {
		conn, err := tr.ln.Accept()
		if err != nil {
			return
		}
		tr.mu.Lock()
		tr.conns++
		idx := len(tr.framesPerCpn)
		tr.framesPerCpn = append(tr.framesPerCpn, 0)
		tr.mu.Unlock()
		go func() {
			defer func() { _ = conn.Close() }()
			for {
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, lenBuf); err != nil {
					return
				}
				n := int(lenBuf[0])<<8 | int(lenBuf[1])
				payload := make([]byte, n)
				if _, err := io.ReadFull(conn, payload); err != nil {
					return
				}
				tr.mu.Lock()
				tr.frames++
				tr.framesPerCpn[idx]++
				tr.mu.Unlock()
				if n >= 2000 {
					// Padded plain-DNS certificate query: echo the ID and
					// the question (RFC 7766 §7 — the client's cert-fetch
					// response check rejects a question-less reply), answer
					// the certificate TXT set.
					resp := &dns.Msg{}
					resp.ID = binary.BigEndian.Uint16(payload[:2])
					req := &dns.Msg{}
					frame := make([]byte, 2+len(payload))
					binary.BigEndian.PutUint16(frame, uint16(len(payload))) //nolint:gosec // G115: framed plain-DNS query, protocol-bounded
					copy(frame[2:], payload)
					req.Data = frame
					if req.Unpack() == nil {
						resp.Question = req.Question
					}
					resp.Answer = tr.answer
					if packErr := resp.Pack(); packErr != nil {
						return
					}
					if _, wErr := conn.Write(resp.Data); wErr != nil { // resp.Data IS the frame
						return
					}
					continue
				}
				// Encrypted DNSCrypt query: a well-formed-length garbage
				// response fails decryption — the §5.4.4 contract under test
				// is the framing, not the payload.
				garbage := make([]byte, 300)
				out := make([]byte, 2+len(garbage))
				binary.BigEndian.PutUint16(out, uint16(len(garbage))) //nolint:gosec // G115: fixed-size buffer
				copy(out[2:], garbage)
				if _, wErr := conn.Write(out); wErr != nil {
					return
				}
				return // one transaction per connection (server side)
			}
		}()
	}
}

// TestTCP_OneConnectionPerTransaction pins §5.4.4: the client MUST close the
// TCP connection after the response and MUST NOT run multiple transactions
// on it.  Every connection the client opens — the certificate fetch and the
// encrypted query alike — carries exactly one framed exchange, and the
// client opens a fresh connection per query.
func TestTCP_OneConnectionPerTransaction(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, classical)},
	}
	tr := startFramedTCPTracker(t, answer)

	c := New(nil)
	server := &config.UpstreamServer{
		Address:    tr.addr(),
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Execute over TCP: cert fetch (one connection) + encrypted query (a
	// second connection).  The garbage encrypted response must fail cleanly.
	_, err = c.Execute(ctx, newQuery("example.com."), server, true)
	if err == nil {
		t.Fatal("garbage encrypted response must fail decryption")
	}
	conns, frames, perConn := tr.stats()
	if conns != 2 {
		t.Fatalf("TCP connections = %d, want 2 (cert fetch + encrypted query, no pooling)", conns)
	}
	if frames != 2 {
		t.Fatalf("TCP frames = %d, want 2", frames)
	}
	for i, n := range perConn {
		if n != 1 {
			t.Fatalf("connection %d served %d transactions, want exactly 1 (§5.4.4)", i, n)
		}
	}

	// The second query must open fresh connections, never reuse one — the
	// decrypt failure invalidated the cached state, so the cert fetch
	// repeats and still nothing shares a connection.
	_, err = c.Execute(ctx, newQuery("example.com."), server, true)
	if err == nil {
		t.Fatal("garbage encrypted response must fail decryption")
	}
	conns, frames, perConn = tr.stats()
	if conns != 4 {
		t.Fatalf("TCP connections after second query = %d, want 4 — a connection must never be reused across queries", conns)
	}
	if frames != 4 {
		t.Fatalf("TCP frames after second query = %d, want 4", frames)
	}
	for i, n := range perConn {
		if n != 1 {
			t.Fatalf("connection %d served %d transactions, want exactly 1 (§5.4.4)", i, n)
		}
	}
}

// TestTCP_CertFetchPerConnection verifies the certificate fetch path alone:
// the padded cert probe goes out as ONE frame on ONE connection, matching
// the per-transaction rule applied to the plain-DNS cert fetch.
func TestTCP_CertFetchPerConnection(t *testing.T) {
	rc := testResolverConfig(t)
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol //nolint:gosec // G115: Unix fits uint32 until 2106; cert windows are unsigned by protocol
	classical, err := rc.NewCert(now-60, now+3600)
	if err != nil {
		t.Fatalf("NewCert: %v", err)
	}
	answer := []dns.RR{
		&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}, Txt: certTXTChunks(t, classical)},
	}
	tr := startFramedTCPTracker(t, answer)

	c := New(nil)
	server := &config.UpstreamServer{
		Address:    tr.addr(),
		ServerName: rc.ProviderName,
		PublicKey:  rc.PublicKey,
	}
	certQuery := &dns.Msg{}
	certQuery.RecursionDesired = true
	certQuery.ID = 0x1234
	certQuery.Question = []dns.RR{&dns.TXT{Hdr: dns.Header{Name: rc.ProviderName + ".", Class: dns.ClassINET}}}
	// §11.3: pad the probe exactly as fetchState does.
	padCertQuery(certQuery, config.DefaultDNSCryptRelayCertProbePaddedLen)
	if len(certQuery.Data) < config.DefaultDNSCryptRelayCertProbePaddedLen {
		t.Fatalf("padded cert query = %d bytes, want >= %d", len(certQuery.Data), config.DefaultDNSCryptRelayCertProbePaddedLen)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := c.fetchCertTCP(ctx, tr.addr(), certQuery.Data, server, nil)
	if err != nil {
		t.Fatalf("fetchCertTCP: %v", err)
	}
	if len(resp.Answer) != 1 {
		t.Fatalf("want 1 answer, got %d", len(resp.Answer))
	}
	// The padded query went out as ONE frame on ONE connection.
	conns, frames, perConn := tr.stats()
	if conns != 1 || frames != 1 || perConn[0] != 1 {
		t.Fatalf("cert fetch: conns=%d frames=%d perConn=%v, want one connection, one frame", conns, frames, perConn)
	}
}

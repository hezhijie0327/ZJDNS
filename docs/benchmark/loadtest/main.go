// benchclient is a multi-protocol DNS load generator for ZJDNS.
//
// It reuses the production transport.Stack — the same code path real
// forwarding/recursive traffic uses — and can drive every protocol the
// server listens on (UDP, TCP, TLS, QUIC, HTTPS, HTTP3, the JSON API,
// DTLS, TLCP, HTTP-TLCP, DTLCP, DNSCrypt).  It exposes its own pprof endpoint so
// client-side profiles (CPU, memory, goroutines, blocking) can be
// captured while the server is profiled on its own endpoint.
//
// Usage:
//
//	go build -o benchclient ./docs/benchmark/loadtest
//	./benchclient -proto quic -addr 127.0.0.1:10784 -workers 32 -seconds 30
//
// See docs/benchmark/loadtest.md for the full methodology (server config,
// per-protocol addresses, pprof capture and analysis).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	_ "net/http/pprof" //nolint:gosec // G108: bench tool intentionally exposes pprof
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	transport "zjdns/server/transport"

	_ "zjdns/server/transport/dnscrypt"
	_ "zjdns/server/transport/odoh"
	_ "zjdns/server/transport/plain"
	_ "zjdns/server/transport/tlcp"
	_ "zjdns/server/transport/tls"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

type counters struct {
	ok     atomic.Int64
	fail   atomic.Int64
	latSum atomic.Int64
	latMax atomic.Int64
	latMin atomic.Int64
	// port counts client-side ephemeral-port exhaustion (EADDRNOTAVAIL/
	// EADDRINUSE on the load generator's own dial) — an environment
	// artifact of the dial-per-query rows on loopback, counted separately
	// so fail= carries only transport-real failures; retried counts the
	// port-class errors the single immediate retry was ATTEMPTED for
	// (whether it recovered is visible as ok= vs port=).
	port    atomic.Int64
	retried atomic.Int64
}

func (c *counters) init() { c.latMin.Store(1 << 62) }

func main() {
	proto := flag.String("proto", "udp", "protocol: udp tcp tls quic https json json3 json-tlcp http3 odoh odoh3 odoh-tlcp dtls tlcp http-tlcp dtlcp dnscrypt dnscrypt-tcp")
	addr := flag.String("addr", "127.0.0.1:10533", "server address (full URL for https/http3/odoh*/http-tlcp)")
	serverName := flag.String("servername", "zjdns-test.local", "TLS ServerName (DNSCrypt: provider name)")
	publicKey := flag.String("public-key", "", "DNSCrypt provider public key (hex)")
	relay := flag.String("relay", "", "relay hop: an ODoH URI template for odoh/odoh3/odoh-tlcp (e.g. https://127.0.0.1:11446/proxy{?targethost,targetpath}) or the anonymized DNSCrypt relay address/sdns:// stamp for dnscrypt/dnscrypt-tcp (empty = direct to target)")
	workers := flag.Int("workers", 32, "concurrency")
	seconds := flag.Int("seconds", 30, "duration")
	qname := flag.String("qname", "www.bench.test.", "query name (must match a zone rule)")
	qnames := flag.String("d", "", "file of qnames to rotate through (one per line; overrides -qname)")
	// Outbound mTLS (upstreams[].client_cert): the certificate pair the
	// mTLS-armed test server demands — cert/key for the standard TLS family,
	// the GB/T 38636 sign/enc dual pair for TLCP/DTLCP.
	clientCert := flag.String("client-cert", "", "client certificate file for outbound mTLS (standard TLS family)")
	clientKey := flag.String("client-key", "", "client key file for outbound mTLS (standard TLS family)")
	signCert := flag.String("client-sign-cert", "", "client sign certificate for outbound mTLS (TLCP family)")
	signKey := flag.String("client-sign-key", "", "client sign key for outbound mTLS (TLCP family)")
	encCert := flag.String("client-enc-cert", "", "client enc certificate for outbound mTLS (TLCP family)")
	encKey := flag.String("client-enc-key", "", "client enc key for outbound mTLS (TLCP family)")
	pprofAddr := flag.String("pprof", "127.0.0.1:6061", "client pprof listen address")
	outFile := flag.String("o", "", "append result line to file")
	flag.Parse()

	// Optional qname rotation file: load once, workers round-robin through it.
	var qnameList []string
	if *qnames != "" {
		data, err := os.ReadFile(*qnames)
		if err != nil {
			fmt.Fprintf(os.Stderr, "reading qname file: %v\n", err)
			os.Exit(1)
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				qnameList = append(qnameList, line)
			}
		}
		if len(qnameList) == 0 {
			fmt.Fprintln(os.Stderr, "qname file is empty")
			os.Exit(1)
		}
	}

	// Validate before any defer/goroutine setup: os.Exit would skip them.
	if *workers <= 0 {
		fmt.Fprintln(os.Stderr, "error: -workers must be > 0")
		os.Exit(1)
	}
	if *seconds <= 0 {
		fmt.Fprintln(os.Stderr, "error: -seconds must be > 0")
		os.Exit(1)
	}

	// Enable the block profile (off by default in Go) so
	// /debug/pprof/block shows where queries wait.
	runtime.SetBlockProfileRate(1)
	//nolint:gosec // G114: bench tool pprof endpoint; localhost-only diagnostics
	go func() {
		defer zdnsutil.HandlePanic("loadtest pprof")
		_ = http.ListenAndServe(*pprofAddr, nil) // _ = error: diagnostics endpoint, best-effort
	}()

	client := transport.NewStack()
	defer client.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer zdnsutil.HandlePanic("loadtest signal")
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		<-sig
		cancel()
	}()

	var c counters
	c.init()
	server := &config.UpstreamServer{
		Address:       *addr,
		Protocol:      *proto,
		ServerName:    *serverName,
		SkipTLSVerify: true, // self-signed test certificates
		PublicKey:     *publicKey,
		Relay:         *relay,
	}
	if *clientCert != "" || *signCert != "" {
		server.ClientCert = &config.ClientCertSettings{
			CertFile:     *clientCert,
			KeyFile:      *clientKey,
			SignCertFile: *signCert,
			SignKeyFile:  *signKey,
			EncCertFile:  *encCert,
			EncKeyFile:   *encKey,
		}
	}

	testStart := time.Now()
	deadline := testStart.Add(time.Duration(*seconds) * time.Second)
	var wg sync.WaitGroup
	var qc atomic.Int64 // round-robin index over qnameList
	for range *workers {
		wg.Go(func() {
			for {
				if ctx.Err() != nil || time.Now().After(deadline) {
					return
				}
				qn := *qname
				if len(qnameList) > 0 {
					qn = qnameList[int(qc.Add(1))%len(qnameList)]
				}
				ok, lat, qerr := queryOnce(ctx, client, server, qn)
				if lat >= 0 && !ok && isPortExhaustion(qerr) {
					// One immediate retry: a fresh dial picks a different
					// source port, and the exhaustion window (TIME_WAIT
					// recycling) is per-port — the retry almost always
					// lands.  A second port error counts as port=, never
					// fail= (the transport under test did not fail).
					c.retried.Add(1)
					ok, lat, qerr = queryOnce(ctx, client, server, qn)
					if lat >= 0 && !ok && isPortExhaustion(qerr) {
						c.port.Add(1)
						continue
					}
				}
				if lat < 0 {
					// A panicked iteration carries no latency sample — it
					// counts as a failure only.
					c.fail.Add(1)
					if c.fail.Load() <= 3 {
						fmt.Printf("  ERR: %v\n", qerr)
					}
					continue
				}
				c.latSum.Add(lat)
				for {
					cur := c.latMax.Load()
					if lat <= cur || c.latMax.CompareAndSwap(cur, lat) {
						break
					}
				}
				for {
					cur := c.latMin.Load()
					if lat >= cur || c.latMin.CompareAndSwap(cur, lat) {
						break
					}
				}
				if ok {
					c.ok.Add(1)
				} else {
					c.fail.Add(1)
					if c.fail.Load() <= 3 {
						fmt.Printf("  ERR: %v\n", qerr)
					}
				}
			}
		})
	}
	wg.Wait()

	ok := c.ok.Load()
	fail := c.fail.Load()
	// Measure the ACTUAL query window, not the configured duration: an
	// early Ctrl-C exit must not understate QPS by dividing by the full
	// configured seconds.
	elapsed := time.Since(testStart).Seconds()
	// A relayed row gets its own baseline label — dnscrypt and dnscrypt-relay
	// are different code paths (the anonymized hop) and must not share a row.
	label := *proto
	if *relay != "" {
		label += "-relay"
	}
	line := fmt.Sprintf("proto=%-10s ok=%-8d fail=%-6d port=%-6d retried=%-6d qps=%-10.1f avg=%-8.2fms min=%-8.2fms max=%-8.2fms\n",
		label, ok, fail, c.port.Load(), c.retried.Load(), float64(ok)/elapsed,
		float64(c.latSum.Load())/float64(max(ok, 1))/1000.0,
		float64(c.latMin.Load())/1000.0, float64(c.latMax.Load())/1000.0)
	fmt.Print(line)
	if *outFile != "" {
		f, err := os.OpenFile(*outFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "writing output file: %v\n", err)
		} else {
			_, _ = f.WriteString(line)
			_ = f.Close()
		}
	}
}

// queryOnce performs one load iteration: build the query, exchange it, and
// measure the wall latency.
func queryOnce(ctx context.Context, client *transport.Stack, server *config.UpstreamServer, qn string) (answered bool, latUs int64, qerr error) {
	defer func() {
		// The guard wraps THIS body: one iteration's panic is a failed
		// iteration, never a retired worker lane (a guard on the loop frame
		// would end the lane on the first panic and silently freeze its
		// share of the counters).
		if rec := recover(); rec != nil {
			zdnsutil.LogPanic("loadtest query", rec)
			answered, qerr = false, fmt.Errorf("query iteration panicked: %v", rec)
			latUs = -1 // negative: the worker skips the min/avg accounting — a zero would poison both
		}
	}()
	msg := new(dns.Msg)
	dnsutil.SetQuestion(msg, dnsutil.Fqdn(qn), dns.TypeA)
	msg.UDPSize = 1232

	start := time.Now()
	result := client.ExecuteQuery(ctx, msg, server)
	latUs = time.Since(start).Microseconds()
	if result.Error == nil && result.Response != nil {
		answered = true
		return answered, latUs, nil
	}
	return answered, latUs, result.Error
}

// isPortExhaustion reports whether err is the load generator's own
// ephemeral-port exhaustion (EADDRNOTAVAIL/EADDRINUSE on dial) — the
// documented artifact of dial-per-query rows at loopback rates (the
// draft §5.4.4 one-transaction-per-connection shape), not a failure of
// the transport under test.
func isPortExhaustion(err error) bool {
	return err != nil && (errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EADDRINUSE))
}

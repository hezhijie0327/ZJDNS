package resolver

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	zdnsutil "zjdns/internal/dnsutil"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// protoCountingClient counts queries per (address, protocol) and scripts the
// per-address handler.
type protoCountingClient struct {
	mu       sync.Mutex
	counts   map[string]int
	handlers map[string]nsScriptHandler
}

func (c *protoCountingClient) ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result {
	c.mu.Lock()
	c.counts[server.Address+"|"+server.Protocol]++
	h, ok := c.handlers[server.Address]
	c.mu.Unlock()
	if !ok {
		return &transport.Result{Error: errors.New("unscripted address " + server.Address)}
	}
	return h(ctx, msg)
}

func (c *protoCountingClient) queried(addr, proto string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[addr+"|"+proto]
}

// ── A10-3: the lame-delegation success terminal keeps the response rcode ────

// TestCheckLameDelegation_KeepsResponseRcode is the A10-3 red test: an
// authoritative NXDOMAIN whose authority section carries the zone's own NS
// RRset at the apex (a legal RFC 2308 negative answer shape) takes the lame
// terminal — the client must receive NXDOMAIN, not a silently rewritten
// NOERROR/NODATA.
func TestCheckLameDelegation_KeepsResponseRcode(t *testing.T) {
	r := newTestRecursiveWithHelpers()
	resp := &dns.Msg{
		Rcode: dns.RcodeNameError,
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	resp.Authoritative = true
	termRes := r.checkLameDelegation(resp, "example.com.", "example.com.", true, false, nil, &dnssecChain{})
	if termRes == nil {
		t.Fatal("should return terminal result for authoritative self-referral")
	}
	if termRes.Rcode != dns.RcodeNameError {
		t.Fatalf("lame terminal dropped the response rcode: got %s, want NXDOMAIN", dns.RcodeToString[termRes.Rcode])
	}
}

// ── A10-4: walk terminals carry the accumulated poisonSeen ──────────────────

// TestWalkTerminalsCarryPoisonSeen is the A10-4 red test: poisonSeen is set
// when any delegation level observes a poison verdict; the CNAME resolver
// forces TCP for subsequent hops based on the walk result's Poisoned flag
// (cname.go forceTCP := poisonOccurred) — a terminal that drops the mark
// re-exposes the poisoned level's transport to the next hop.
func TestWalkTerminalsCarryPoisonSeen(t *testing.T) {
	r := newTestRecursiveWithHelpers()

	// processAnswerWithDNSSEC terminal (a full validator is needed for the
	// isDNSSECValid probe — newTestRecursive provides a keyless one).
	rr := newTestRecursive()
	msg := &dns.Msg{Answer: []dns.RR{aRec("www.example.com.", "192.0.2.1")}}
	chain := &dnssecChain{}
	q := Question{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	var validated bool
	term := rr.processAnswerWithDNSSEC(context.Background(), msg, nil, q, "example.com.", nil, true, true, chain, &validated, nil, 0)
	if term == nil {
		t.Fatal("unsigned answer must produce a terminal result")
	}
	if !term.Poisoned {
		t.Error("processAnswerWithDNSSEC terminal dropped poisonSeen")
	}

	// checkLameDelegation terminal (both arms).
	referral := &dns.Msg{
		Ns: []dns.RR{
			&dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}, Ns: "ns1.example.com."},
		},
	}
	if termRes := r.checkLameDelegation(referral, "example.com.", "example.com.", false, true, nil, &dnssecChain{}); termRes == nil || !termRes.Poisoned {
		t.Errorf("checkLameDelegation lame arm dropped poisonSeen: %+v", termRes)
	}
	nxResp := &dns.Msg{Rcode: dns.RcodeNameError, Ns: referral.Ns}
	nxResp.Authoritative = true
	if termRes := r.checkLameDelegation(nxResp, "example.com.", "example.com.", true, true, nil, &dnssecChain{}); termRes == nil || !termRes.Poisoned {
		t.Errorf("checkLameDelegation success arm dropped poisonSeen: %+v", termRes)
	}

	// collectBestNSMatch terminal (no NS records → the response terminal).
	nsMsg := &dns.Msg{}
	_, _, _, termRes := r.collectBestNSMatch(nsMsg, "example.com.", "www.example.com.", "www.example.com.", "www.example.com.", false, false, true, nil, &dnssecChain{})
	if termRes == nil || !termRes.Poisoned {
		t.Errorf("collectBestNSMatch terminal dropped poisonSeen: %+v", termRes)
	}
}

// ── end-to-end: poison verdict at one level rides the walk result ───────────

// TestResolvePoisonedLevelTerminalCarriesPoisoned drives resolve over a
// forced-TCP walk where the root level returned a clean referral alongside a
// malformed NXDOMAIN+answer injection: the injection is rejected
// (ns_concurrent's transport-agnostic poison gate) and the walk continues on
// the clean referral — the terminal must carry Poisoned so the CNAME
// resolver keeps forcing TCP for later hops.
func TestResolvePoisonedLevelTerminalCarriesPoisoned(t *testing.T) {
	rootHintsLoaded.Store(true)
	oldHints := rootHints
	rootHints = map[string][]string{
		"a.root-servers.test.": {"10.9.0.1:53", "10.9.0.3:53"},
	}
	t.Cleanup(func() { rootHints = oldHints })

	referral := func(msg *dns.Msg) *dns.Msg {
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = false
		resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "example.net.", Class: dns.ClassINET}, Ns: "ns1.example.net."})
		resp.Extra = append(resp.Extra, aRec("ns1.example.net.", "10.9.0.2"))
		return resp
	}
	cnameAnswer := func(msg *dns.Msg) *dns.Msg {
		resp := zdnsutil.SetReply(new(dns.Msg), msg)
		resp.Authoritative = true
		resp.Answer = append(resp.Answer, &dns.CNAME{
			Hdr:    dns.Header{Name: dnsutil.Fqdn("mid.example.net"), Class: dns.ClassINET, TTL: 300},
			Target: dnsutil.Fqdn("final.example.org"),
		})
		return resp
	}
	client := &protoCountingClient{
		counts: map[string]int{},
		handlers: map[string]nsScriptHandler{
			"10.9.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
				// Hold the clean referral briefly so the poisoned peer's
				// rejection reliably lands first — the verdict must be
				// poisoned when the winner is served, not racy.
				select {
				case <-time.After(30 * time.Millisecond):
					return &transport.Result{Response: referral(msg)}
				case <-ctx.Done():
					return &transport.Result{Error: ctx.Err()}
				}
			},
			"10.9.0.3:53": func(_ context.Context, msg *dns.Msg) *transport.Result {
				// Malformed NXDOMAIN+answer (AA absent, non-alias record) —
				// ns_concurrent rejects it and marks poisonRejected.
				resp := zdnsutil.SetReply(new(dns.Msg), msg)
				resp.Rcode = dns.RcodeNameError
				resp.Answer = append(resp.Answer, aRec("mid.example.net.", "192.0.2.66"))
				return &transport.Result{Response: resp}
			},
			"10.9.0.2:53": func(_ context.Context, msg *dns.Msg) *transport.Result {
				return &transport.Result{Response: cnameAnswer(msg)}
			},
		},
	}

	rr := newTestRecursive()
	rr.resolver.queryClient = client
	rr.resolver.buildMsg = func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
		return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
	}

	// forceTCP=true mirrors the CNAME resolver's post-poison hop: a poison
	// verdict no longer restarts the walk, so the terminal must carry it.
	qr := rr.resolve(context.Background(), Question{Name: "mid.example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil, 0, true, false)
	if qr.Err != nil {
		t.Fatalf("unexpected walk error: %v", qr.Err)
	}
	if len(qr.Answer) == 0 {
		t.Fatal("walk sanity: the clean referral's CNAME answer must survive")
	}
	if !qr.Poisoned {
		t.Error("walk terminal dropped poisonSeen — the next CNAME hop would re-query over UDP")
	}
	// The TCP-forced walk reached the authority over TCP.
	if client.queried("10.9.0.1:53", "tcp") == 0 {
		t.Error("walk sanity: the forced-TCP walk must query over TCP")
	}
}

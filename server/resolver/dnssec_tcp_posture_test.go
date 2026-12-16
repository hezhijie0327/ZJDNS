package resolver

import (
	"context"
	"sync"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/log"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// postureClient records, per QTYPE, the transport of every authority query it
// forwards to the scripted handlers.
type postureClient struct {
	*fakeNSClient
	mu     sync.Mutex
	protos map[uint16]string
}

func (p *postureClient) ExecuteQuery(ctx context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result {
	p.mu.Lock()
	p.protos[dns.RRToType(msg.Question[0])] = server.Protocol
	p.mu.Unlock()
	return p.fakeNSClient.ExecuteQuery(ctx, msg, server)
}

func (p *postureClient) protocol(qtype uint16) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.protos[qtype]
}

// TestResolve_TCPWalkQueriesDNSKEYOverTCP pins the walk → chain hand-off of
// the transport posture: a walk on TCP (the poisonguard restart) keeps its
// DNSKEY prefetch on TCP — from a root start and from a cached signed
// delegation, where the chain is rebuilt.
func TestResolve_TCPWalkQueriesDNSKEYOverTCP(t *testing.T) {
	cases := []struct {
		name      string
		seedDeleg bool
	}{
		{"root start", false},
		{"signed delegation-cache start", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rootHintsLoaded = true
			oldHints := rootHints
			rootHints = map[string][]string{"a.root-servers.test.": {"10.9.0.1:53"}}
			t.Cleanup(func() { rootHints = oldHints })

			rootHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
				if dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
					return nsReply(msg, dns.RcodeSuccess)
				}
				resp := zdnsutil.SetReply(new(dns.Msg), msg)
				resp.Ns = append(resp.Ns, &dns.NS{
					Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 300},
					Ns:  "ns.test.",
				})
				resp.Extra = append(resp.Extra, aRec("ns.test.", "10.9.0.2"))
				return &transport.Result{Response: resp}
			}
			tldHandler := func(ctx context.Context, msg *dns.Msg) *transport.Result {
				if dns.RRToType(msg.Question[0]) == dns.TypeDNSKEY {
					return nsReply(msg, dns.RcodeSuccess)
				}
				resp := zdnsutil.SetReply(new(dns.Msg), msg)
				resp.Answer = append(resp.Answer, aRec("example.test.", "192.0.2.1"))
				return &transport.Result{Response: resp}
			}

			client := &postureClient{
				fakeNSClient: &fakeNSClient{handlers: map[string]nsScriptHandler{
					"10.9.0.1:53": rootHandler,
					"10.9.0.2:53": tldHandler,
				}},
				protos: map[uint16]string{},
			}
			r := newPrefetchTestRecursive(client)
			if c.seedDeleg {
				r.delegations.Set("test.", &delegationEntry{
					zone:    "test.",
					parent:  ".",
					nsNames: []string{"ns.test."},
					addrs:   []string{"10.9.0.2:53"},
					ds:      []*dns.DS{{Hdr: dns.Header{Name: "test.", Class: dns.ClassINET, TTL: 300}}},
					ts:      log.NowUnix(),
					ttl:     3600,
				})
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			r.resolve(ctx, Question{Name: "example.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil, 0, true, false)

			if got := client.protocol(dns.TypeDNSKEY); got != config.ProtoTCP {
				t.Fatalf("DNSKEY query of a TCP walk went over %q, want %q", got, config.ProtoTCP)
			}
		})
	}
}

// TestDNSSESSubqueriesInheritWalkTCPPosture pins the validation sub-queries
// on the chain's posture: DS, DNSKEY, CDS and CDNSKEY all ride chain.forceTCP
// — an injection that moved the walk to TCP would otherwise still own the UDP
// path the chain of trust rides (field run, 2026-12: a 7ms forged DNSKEY
// answer turned a signed, injected domain into EDE 6 under a walk that had
// already restarted on TCP) — while a UDP walk keeps them on UDP.
func TestDNSSESSubqueriesInheritWalkTCPPosture(t *testing.T) {
	zone := "example.com."
	zoneKey, _ := genTestKey(zone, dns.FlagSEP|dns.FlagZONE)
	servers := []string{"10.0.0.1:53"}

	tests := []struct {
		name  string
		qtype uint16
		force bool
		run   func(r *Recursive, chain *dnssecChain)
	}{
		{"DNSKEY follows a TCP walk", dns.TypeDNSKEY, true, func(r *Recursive, chain *dnssecChain) {
			r.fetchZoneDNSKEYs(context.Background(), servers, zone, chain)
		}},
		{"DS follows a TCP walk", dns.TypeDS, true, func(r *Recursive, chain *dnssecChain) {
			r.verifyNoDSInParent(context.Background(), servers, "www."+zone, zone, chain)
		}},
		{"CDS follows a TCP walk", dns.TypeCDS, true, func(r *Recursive, chain *dnssecChain) {
			r.verifyViaCDS(context.Background(), servers, zone, chain)
		}},
		{"CDNSKEY follows a TCP walk", dns.TypeCDNSKEY, true, func(r *Recursive, chain *dnssecChain) {
			r.verifyViaCDNSKEY(context.Background(), servers, zone, chain)
		}},
		{"DNSKEY stays on UDP for a UDP walk", dns.TypeDNSKEY, false, func(r *Recursive, chain *dnssecChain) {
			r.fetchZoneDNSKEYs(context.Background(), servers, zone, chain)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := &postureClient{
				fakeNSClient: &fakeNSClient{handlers: map[string]nsScriptHandler{
					"10.0.0.1:53": func(_ context.Context, msg *dns.Msg) *transport.Result {
						return nsReply(msg, dns.RcodeSuccess)
					},
				}},
				protos: map[uint16]string{},
			}
			r := newTestRecursiveNS(client)
			r.resolver.validator = &Validator{Crypto: dnssec.NewCryptoValidator(nil), Poisonguard: &defense.Detector{}}
			chain := &dnssecChain{
				forceTCP:    tt.force,
				childDS:     []*dns.DS{zoneKey.ToDS(dns.SHA256)},
				zoneDNSKEYs: []*dns.DNSKEY{zoneKey},
			}

			tt.run(r, chain)

			want := config.ProtoUDP
			if tt.force {
				want = config.ProtoTCP
			}
			if got := client.protocol(tt.qtype); got != want {
				t.Fatalf("%s query went over %q, want %q", dns.TypeToString[tt.qtype], got, want)
			}
		})
	}
}

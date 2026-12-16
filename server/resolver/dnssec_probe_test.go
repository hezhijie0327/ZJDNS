package resolver

import (
	"context"
	"testing"
	"zjdns/config"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	zdnsutil "zjdns/internal/dnsutil"
)

// dnssecProbeClient answers the probe query with or without the covering
// RRSIG, per upstream address.
type dnssecProbeClient struct {
	signs map[string]bool
}

// dnssecProbeErrorClient fails every exchange.
type dnssecProbeErrorClient struct{}

func (c *dnssecProbeErrorClient) ExecuteQuery(context.Context, *dns.Msg, *config.UpstreamServer) *transport.Result {
	return &transport.Result{Error: context.DeadlineExceeded}
}

func (c *dnssecProbeClient) ExecuteQuery(_ context.Context, msg *dns.Msg, server *config.UpstreamServer) *transport.Result {
	resp := zdnsutil.SetReply(new(dns.Msg), msg)
	resp.Rcode = dns.RcodeSuccess
	resp.Answer = append(resp.Answer, &dns.DNSKEY{
		Hdr:   dns.Header{Name: ".", Class: dns.ClassINET, TTL: 172800},
		Flags: 257, Protocol: 3, Algorithm: dns.RSASHA256,
	})
	if c.signs[server.Address] {
		resp.Answer = append(resp.Answer, &dns.RRSIG{
			Hdr:         dns.Header{Name: ".", Class: dns.ClassINET, TTL: 172800},
			TypeCovered: dns.TypeDNSKEY,
		})
	}
	return &transport.Result{Response: resp}
}

// TestProbeDNSSECUpstreams pins the startup diagnostic: the probe reports
// exactly the dnssec_enforce forwarding upstreams whose NOERROR answer
// carries no RRSIG, and ignores recursive upstreams and non-enforcing ones.
func TestProbeDNSSECUpstreams(t *testing.T) {
	r := &Resolver{
		upstream: &upstreamSet{servers: []*config.UpstreamServer{
			{Address: "strip.test:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
			{Address: "ok.test:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
			{Address: "recursive", Protocol: config.ProtoRecursive, DNSSECEnforce: new(true)},
			{Address: "unenforced.test:53", Protocol: config.ProtoUDP},
		}},
		queryClient: &dnssecProbeClient{signs: map[string]bool{"ok.test:53": true}},
	}
	got := r.ProbeDNSSECUpstreams(context.Background())
	if len(got) != 1 || got[0] != "strip.test:53" {
		t.Fatalf("ProbeDNSSECUpstreams = %v, want exactly [strip.test:53]", got)
	}
}

// TestProbeDNSSECUpstreams_InconclusiveNotReported pins the evidence bar:
// a transport error must not produce a warning about a perfectly good
// upstream (the network may simply be down at startup).
func TestProbeDNSSECUpstreams_InconclusiveNotReported(t *testing.T) {
	r := &Resolver{
		upstream: &upstreamSet{servers: []*config.UpstreamServer{
			{Address: "down.test:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
		}},
		queryClient: &dnssecProbeErrorClient{},
	}
	if got := r.ProbeDNSSECUpstreams(context.Background()); len(got) != 0 {
		t.Fatalf("inconclusive probe reported %v as stripping", got)
	}
}

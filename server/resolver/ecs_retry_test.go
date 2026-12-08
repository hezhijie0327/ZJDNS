package resolver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/defense"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// ecsBuildMsg mirrors BuildQueryMsg's SUBNET attachment minimally: ecs != nil
// → the pseudo section carries a SUBNET option.
func ecsBuildMsg(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
	m := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
	if ecs != nil {
		m.Pseudo = append(m.Pseudo, &dns.SUBNET{Family: ecs.Family, Netmask: ecs.SourcePrefix, Scope: ecs.ScopePrefix})
	}
	return m
}

// ecsQuery is the shared ECS-bearing question for the retry tests.
func ecsQuery() (q Question, ecs *edns.ECSOption) {
	q = Question{Name: "geo.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	ecs = &edns.ECSOption{Family: 1, Address: net.IPv4(203, 0, 113, 1).To4(), SourcePrefix: 24}
	return q, ecs
}

// TestRemoveSUBNET covers hasSUBNET/removeSUBNET: mixed pseudo sections keep
// the non-ECS options and stay in place.
func TestRemoveSUBNET(t *testing.T) {
	mqquery := &dns.MQQUERY{}
	subnet := &dns.SUBNET{}
	pseudo := []dns.RR{subnet, mqquery, subnet}

	if !hasSUBNET(pseudo) {
		t.Fatal("hasSUBNET = false, want true")
	}
	out := removeSUBNET(pseudo)
	if hasSUBNET(out) {
		t.Fatal("hasSUBNET after remove = true, want false")
	}
	if len(out) != 1 || out[0] != mqquery {
		t.Fatalf("removeSUBNET kept %d options, want [MQQUERY]", len(out))
	}
	if hasSUBNET(nil) {
		t.Fatal("hasSUBNET(nil) = true, want false")
	}
	if out := removeSUBNET(nil); out != nil {
		t.Fatalf("removeSUBNET(nil) = %v, want nil", out)
	}
}

// TestQueryUpstream_REFUSEDWithECSRetriesOptionless verifies RFC 7871 §7.1.2
// on the forwarding path: the first (ECS-bearing) query is REFUSED, the retry
// is ECS-free, and the optionless answer wins.
func TestQueryUpstream_REFUSEDWithECSRetriesOptionless(t *testing.T) {
	var calls atomic.Int32
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if calls.Add(1) == 1 {
				if !hasSUBNET(msg.Pseudo) {
					t.Error("first query should carry the ECS SUBNET")
				}
				return nsReply(msg, dns.RcodeRefused)
			}
			if hasSUBNET(msg.Pseudo) {
				t.Error("optionless retry still carries the ECS SUBNET (RFC 7871 §7.1.2)")
			}
			return nsReply(msg, dns.RcodeSuccess)
		},
	}}
	r := newTestResolver(client)
	r.buildMsg = ecsBuildMsg
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})

	q, ecs := ecsQuery()
	qr := r.Query(t.Context(), q, ecs)

	if qr.Err != nil {
		t.Fatalf("unexpected error: %v", qr.Err)
	}
	if qr.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR from the optionless retry", dns.RcodeToString[qr.Rcode])
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (REFUSED + optionless retry)", got)
	}
}

// TestQueryUpstream_REFUSEDStickyWithoutECS verifies the retry happens once:
// an upstream that REFUSEDs both the ECS-bearing and the optionless query
// does not loop (the second REFUSED falls through as before).
func TestQueryUpstream_REFUSEDStickyWithoutECS(t *testing.T) {
	var calls atomic.Int32
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			calls.Add(1)
			return nsReply(msg, dns.RcodeRefused)
		},
	}}
	r := newTestResolver(client)
	r.buildMsg = ecsBuildMsg
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})

	q, ecs := ecsQuery()
	qr := r.Query(t.Context(), q, ecs)

	if qr.Err == nil {
		t.Fatal("expected the persistent REFUSED to surface as an error")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want exactly 2 (no retry loop)", got)
	}
}

// TestQueryUpstream_REFUSEDWithoutECSIsNotRetried verifies the no-ECS
// behaviour is unchanged: a REFUSED answer to an ECS-free query is dropped
// without any optionless retry (nothing to strip).
func TestQueryUpstream_REFUSEDWithoutECSIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			calls.Add(1)
			return nsReply(msg, dns.RcodeRefused)
		},
	}}
	r := newTestResolver(client)
	r.buildMsg = ecsBuildMsg
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})

	q, _ := ecsQuery()
	qr := r.Query(t.Context(), q, nil)

	if qr.Err == nil {
		t.Fatal("expected the REFUSED to surface as an error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 (no ECS, no retry)", got)
	}
}

// TestQueryNameservers_REFUSEDWithECSRetriesOptionless verifies RFC 7871 §7.3
// on the recursive walk: an authority refusing the ECS-bearing data query is
// retried optionless at the same level and its NOERROR wins.
func TestQueryNameservers_REFUSEDWithECSRetriesOptionless(t *testing.T) {
	var calls atomic.Int32
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if calls.Add(1) == 1 {
				if !hasSUBNET(msg.Pseudo) {
					t.Error("first query should carry the ECS SUBNET")
				}
				return nsReply(msg, dns.RcodeRefused)
			}
			if hasSUBNET(msg.Pseudo) {
				t.Error("optionless retry still carries the ECS SUBNET (RFC 7871 §7.3)")
			}
			return nsReply(msg, dns.RcodeSuccess)
		},
	}}
	r := newTestRecursiveNS(client)
	r.resolver.buildMsg = ecsBuildMsg

	q, ecs := ecsQuery()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	resp, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53"}, q, ecs, false, "example.com.", &defense.Detector{}, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR from the optionless retry", dns.RcodeToString[resp.Rcode])
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2 (REFUSED + optionless retry)", got)
	}
}

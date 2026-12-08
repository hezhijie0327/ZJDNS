package resolver

import (
	"bytes"
	"context"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// algoProbe reports whether an outbound query's pseudo section carries all
// three RFC 6975 options with the expected algorithm lists.  The probe runs
// inside the fake client's handler — the msg is pooled (zeroed) as soon as
// the worker finishes, so pointers must not outlive the call.
func algoProbe(msg *dns.Msg, sig *edns.AlgoSignal) (dau, dhu, n3u bool) {
	for _, o := range msg.Pseudo {
		switch v := o.(type) {
		case *dns.DAU:
			dau = bytes.Equal(v.AlgCode, sig.DAU)
		case *dns.DHU:
			dhu = bytes.Equal(v.AlgCode, sig.DHU)
		case *dns.N3U:
			n3u = bytes.Equal(v.AlgCode, sig.N3U)
		}
	}
	return
}

// newAlgoRelayResolver builds a full resolver via New (the RFC 6975 §4.2.2
// buildMsg wrapper lives there) with the scripted fake client.
func newAlgoRelayResolver(t *testing.T, dnssecEnforce bool, client UpstreamClient) *Resolver {
	t.Helper()
	ednsHandler, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("edns handler: %v", err)
	}
	r, err := New(&Config{
		QueryClient: client,
		EDNS:        ednsHandler,
		BuildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
		},
		Cache:         cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil),
		DNSSECEnforce: dnssecEnforce,
	})
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	t.Cleanup(func() { _ = r.cache.Close() })
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}})
	return r
}

// TestAlgoSignalRelayedWhenNotValidating verifies RFC 6975 §4.2.2: a resolver
// with dnssec_enforce off copies the downstream client's DAU/DHU/N3U onto the
// outbound query; §4.2.1 (validating) never advertises.
func TestAlgoSignalRelayedWhenNotValidating(t *testing.T) {
	sig := &edns.AlgoSignal{DAU: []byte{8, 10, 13, 15}, DHU: []byte{2}, N3U: []byte{1}}
	question := Question{Name: "relay.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, Algo: sig}

	for _, tc := range []struct {
		name    string
		enforce bool
		want    bool
	}{
		{"non-validating relays (§4.2.2 MUST)", false, true},
		{"validating never advertises (§4.2.1)", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var relayed bool
			client := &fakeNSClient{handlers: map[string]nsScriptHandler{
				"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
					dau, dhu, n3u := algoProbe(msg, sig)
					relayed = dau && dhu && n3u
					return nsReply(msg, dns.RcodeNameError)
				},
			}}
			r := newAlgoRelayResolver(t, tc.enforce, client)

			qr := r.Query(t.Context(), question, nil)
			if qr.Rcode != dns.RcodeNameError {
				t.Fatalf("rcode = %d, want the scripted NXDOMAIN", qr.Rcode)
			}
			if relayed != tc.want {
				t.Fatalf("outbound relay = %t, want %t", relayed, tc.want)
			}
		})
	}
}

// TestAlgoSignalAbsentQuestion verifies a client without the options produces
// no signal on the outbound query.
func TestAlgoSignalAbsentQuestion(t *testing.T) {
	var leaked bool
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			for _, o := range msg.Pseudo {
				switch o.(type) {
				case *dns.DAU, *dns.DHU, *dns.N3U:
					leaked = true
				}
			}
			return nsReply(msg, dns.RcodeNameError)
		},
	}}
	r := newAlgoRelayResolver(t, false, client)

	qr := r.Query(t.Context(), Question{Name: "clean.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want the scripted NXDOMAIN", qr.Rcode)
	}
	if leaked {
		t.Fatal("outbound query carries an algorithm signal without a client option to relay")
	}
}

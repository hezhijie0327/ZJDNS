package resolver

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/defense"
	"zjdns/server/resolver/dnssec"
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
// buildMsg wrapper lives there) with the scripted fake client.  validating
// wires the trust anchors — the RFC 6975 predicate is whether local
// validation RUNS (anchors loaded), not the per-upstream enforce flag.
func newAlgoRelayResolver(t *testing.T, validating bool, client UpstreamClient) *Resolver {
	t.Helper()
	ednsHandler, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatalf("edns handler: %v", err)
	}
	var crypto *dnssec.CryptoValidator
	if validating {
		store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
		t.Cleanup(func() { _ = store.Close() })
		crypto = dnssec.NewCryptoValidator(store)
		rootKSK, _ := genTestKey(".", dns.FlagSEP|dns.FlagZONE)
		crypto.SetRootKeys([]*dns.DNSKEY{rootKSK})
	}
	r, err := New(&Config{
		QueryClient: client,
		Crypto:      crypto,
		EDNS:        ednsHandler,
		BuildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			return dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
		},
		Cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil),
	})
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	t.Cleanup(func() { _ = r.cache.Close() })
	enforce := validating
	r.ConfigureServers([]config.UpstreamServer{{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, DNSSECEnforce: &enforce}})
	return r
}

// TestAlgoSignalOutbound verifies the RFC 6975 outbound rule on the forward
// path: a non-validating upstream's queries copy the downstream client's
// DAU/DHU/N3U verbatim (§4.2.2 MUST); a validating one's carry the union of
// the client's lists and the validator's own (§4.2.1 MUST) — an authority
// that suppresses signatures for algorithms absent from the list would
// otherwise strip exactly the ones this resolver verifies.  An earlier
// revision pinned the validating case to "no options", misreading the
// §4.2.1 MUST NOT, which bounds the final response to the stub, not the
// outgoing queries.
func TestAlgoSignalOutbound(t *testing.T) {
	// 253 and 250 are private-use numbers the validator does not verify:
	// the client's lists must contribute them to the union.
	sig := &edns.AlgoSignal{DAU: []byte{8, 253}, DHU: []byte{2, 250}, N3U: []byte{1}}
	question := Question{Name: "relay.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, Algo: sig}
	union := &edns.AlgoSignal{
		DAU: append(append([]byte{}, dnssec.SupportedAlgorithms.DAU...), 253),
		DHU: append(append([]byte{}, dnssec.SupportedAlgorithms.DHU...), 250),
		N3U: []byte{1},
	}

	for _, tc := range []struct {
		name       string
		validating bool
		enforce    bool // per-upstream refusal flag — must NOT change the union key
		want       *edns.AlgoSignal
		wantRcode  bool // the enforce row SERVFAILs the unproven NXDOMAIN (RFC 4035 §5.5) — only the signal is under test there
	}{
		{"no anchors relays verbatim (§4.2.2 MUST), enforce irrelevant", false, true, sig, true},
		{"anchors loaded unions with its own lists (§4.2.1 MUST), enforce irrelevant", true, false, union, true},
		{"anchors + enforce still unions — enforce is not the §4.2.1 key", true, true, union, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var relayed bool
			client := &fakeNSClient{handlers: map[string]nsScriptHandler{
				"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
					// Only the main question counts: with anchors loaded the
					// validation sub-queries (DS/DNSKEY) also arrive here and
					// carry no signal by design — they must not overwrite the
					// main query's verdict.
					if len(msg.Question) > 0 && dnsutil.Canonical(msg.Question[0].Header().Name) == "relay.example.com." && dns.RRToType(msg.Question[0]) == dns.TypeA {
						dau, dhu, n3u := algoProbe(msg, tc.want)
						relayed = dau && dhu && n3u
					}
					return nsReply(msg, dns.RcodeNameError)
				},
			}}
			r := newAlgoRelayResolver(t, tc.validating, client)
			// Override the per-upstream flag after ConfigureServers to pin
			// that the enforce bit does not flip the union decision.
			for _, s := range r.upstream.list() {
				v := tc.enforce
				s.DNSSECEnforce = &v
			}

			qr := r.Query(t.Context(), question, nil)
			if tc.wantRcode && qr.Rcode != dns.RcodeNameError {
				t.Fatalf("rcode = %d, want the scripted NXDOMAIN", qr.Rcode)
			}
			if !relayed {
				t.Fatalf("outbound query does not carry the expected algorithm lists %v", tc.want)
			}
		})
	}
}

// TestAlgoSignalOutboundRecursive pins the same rule on the recursive walk,
// whose outbound message is built separately (ns_concurrent).
func TestAlgoSignalOutboundRecursive(t *testing.T) {
	sig := &edns.AlgoSignal{DAU: []byte{8, 253}, DHU: []byte{2, 250}, N3U: []byte{1}}
	union := &edns.AlgoSignal{
		DAU: append(append([]byte{}, dnssec.SupportedAlgorithms.DAU...), 253),
		DHU: append(append([]byte{}, dnssec.SupportedAlgorithms.DHU...), 250),
		N3U: []byte{1},
	}
	question := Question{Name: "relay.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, Algo: sig}

	// The walk validates unconditionally (isValidWithDNSSEC on every level),
	// so the §4.2.1 union applies regardless of the enforce flag.
	for _, enforce := range []bool{false, true} {
		t.Run(fmt.Sprintf("enforce=%v unions (§4.2.1 MUST — the walk always validates)", enforce), func(t *testing.T) {
			var carried bool
			client := &fakeNSClient{handlers: map[string]nsScriptHandler{
				"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
					dau, dhu, n3u := algoProbe(msg, union)
					carried = dau && dhu && n3u
					return nsReply(msg, dns.RcodeNameError)
				},
			}}
			r := newTestRecursiveNS(client)
			r.dnssecEnforce = enforce

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, _, err := r.queryNameserversConcurrent(ctx, []string{"10.0.0.1:53"}, question, nil, false, "example.com.", &defense.Detector{}, false); err != nil {
				t.Fatalf("query: %v", err)
			}
			if !carried {
				t.Fatalf("outbound query does not carry the expected algorithm lists %v", union)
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

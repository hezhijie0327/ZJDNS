package resolver

import (
	"context"
	"testing"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/internal/lrumap"
	"zjdns/server/defense"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// newFlagResolver builds the smallest Resolver whose ConfigureServers runs
// the recursive flag propagation.
func newFlagResolver() *Resolver {
	ednsHandler, _ := edns.NewHandler(config.ECSConfig{})
	r := &Resolver{
		queryClient: transport.NewStack(),
		edns:        ednsHandler,
		buildMsg:    func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg { return new(dns.Msg) },
		validator:   &Validator{Poisonguard: &defense.Detector{}},
		upstream:    &upstreamSet{},
	}
	r.recursive = &Recursive{
		delegations: lrumap.New[string, *delegationEntry](10000),
		resolver:    r,
		ctx:         context.Background(),
	}
	r.cname = &Chaser{resolver: r}
	return r
}

// TestConfigureServers_RecursiveEnforceDefault pins the recursive upstream's
// default posture: RFC 4035 §5.5 — a validator serving a recursive query MUST
// return RCODE 2 for an answer whose signatures do not validate.  A recursive
// entry that does not set "dnssec_enforce" therefore fails closed; the key
// set to false is the explicit opt-out, and a forwarding upstream keeps the
// serving-unvalidated default.
func TestConfigureServers_RecursiveEnforceDefault(t *testing.T) {
	tests := []struct {
		name   string
		server config.UpstreamServer
		want   bool
	}{
		{"recursive without the key fails closed", config.UpstreamServer{Protocol: config.ProtoRecursive}, true},
		{"recursive with dnssec_enforce=false opts out", config.UpstreamServer{Protocol: config.ProtoRecursive, DNSSECEnforce: new(false)}, false},
		{"recursive with dnssec_enforce=true", config.UpstreamServer{Protocol: config.ProtoRecursive, DNSSECEnforce: new(true)}, true},
		{"forwarding without the key serves unvalidated", config.UpstreamServer{Address: "10.0.0.1:53", Protocol: config.ProtoUDP}, false},
		// The knob is read per server on the forward path; it never reaches the walker.
		{"forwarding enforce stays on its own path", config.UpstreamServer{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newFlagResolver()
			r.ConfigureServers([]config.UpstreamServer{tt.server})
			if r.recursive.dnssecEnforce != tt.want {
				t.Fatalf("recursive dnssecEnforce = %v, want %v", r.recursive.dnssecEnforce, tt.want)
			}
		})
	}
}

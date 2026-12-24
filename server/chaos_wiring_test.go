package server

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"zjdns/cache"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/stats"

	"codeberg.org/miekg/dns"
)

// TestWireZoneDynamicContent pins the CHAOS control-endpoint wiring: every
// registry name must match its canonical zone rule — case variants and
// missing trailing dots included.  The keys are built by canonicalizing the
// FULL rule name; canonicalizing only the brand fragment and appending a
// dotted suffix double-dots the key ("zjdns..stats.") and silently
// unwires every endpoint.
func TestWireZoneDynamicContent(t *testing.T) {
	rules := []config.ZoneRule{
		{Name: "ZJDNS.stats"},
		{Name: "zjdns.stats.rcode."},
		{Name: "ZJDNS.WHOAMI"},
		{Name: "zjdns.trustanchor."},
		{Name: "zjdns.cache.clear."},
		{Name: "ZJDNS.STATS.CLEAR"},
		{Name: "zjdns.Latency.clear."},
		{Name: "ZJDNS.querylog.clear"},
		{Name: "zjdns.dnscrypt.clear."},
	}
	wireZoneDynamicContent(nil, rules, nil, func() []uint16 { return []uint16{38696, 20326} })
	for _, r := range rules {
		if r.DynamicContent == nil {
			t.Errorf("%s: dynamic content not wired — the endpoint answers as a static rule", r.Name)
		}
	}
}

// TestTrustAnchorContent pins the trustanchor endpoint's unbound-compatible
// answer (daemon/worker.c chaos_trustanchor): one TXT per trust point,
// "<zone> <keytag>…" with ascending tags; no anchors answers the error
// string rather than falling through to the CHAOS refusal.
func TestTrustAnchorContent(t *testing.T) {
	content := trustAnchorContent(func() []uint16 { return []uint16{38696, 20326} })
	if got := content(nil); len(got) != 1 || got[0] != ". 20326 38696" {
		t.Errorf("trustanchor answered %q, want %q", got, []string{". 20326 38696"})
	}
	empty := trustAnchorContent(func() []uint16 { return nil })
	if got := empty(nil); len(got) != 1 || got[0] != "error=trust anchors not loaded" {
		t.Errorf("empty trustanchor answered %q, want the error string", got)
	}
	noProvider := trustAnchorContent(nil)
	if got := noProvider(nil); len(got) != 1 || got[0] != "error=trust anchors not loaded" {
		t.Errorf("nil provider answered %q, want the error string", got)
	}
}

// TestClearEndpointsReportDroppedCount pins the clear endpoints' answer:
// each reports how many items it dropped.  FlushDB used to return 0 for
// every target, so every endpoint answered "…=0" and an operator could not
// tell a cleared cache from an untouched one.
func TestClearEndpointsReportDroppedCount(t *testing.T) {
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	defer func() { _ = store.Close() }()
	store.Set("example.com.", dns.TypeA, dns.ClassINET, nil, []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.1")}}, nil, nil, false, 0)
	store.RecordRequest(&stats.RequestRecord{Qname: "example.com.", Protocol: "udp", Result: stats.ResultMiss, Rcode: dns.RcodeSuccess})
	store.RecordRequest(&stats.RequestRecord{Qname: "example.com.", Protocol: "tcp", Result: stats.ResultHit, Rcode: dns.RcodeSuccess})
	store.UpdateLatency("192.0.2.1", 10)

	rules := []config.ZoneRule{
		{Name: "ZJDNS.cache.clear."}, {Name: "zjdns.stats.clear"}, {Name: "ZJDNS.Latency.clear."}, {Name: "zjdns.querylog.clear"},
	}
	wireZoneDynamicContent(store, rules, nil, nil)
	answer := func(endpoint string) string {
		t.Helper()
		for _, r := range rules {
			if zdnsutil.Canonical(r.Name) == zdnsutil.Canonical("zjdns."+endpoint) {
				return strings.Join(r.DynamicContent(net.IPv4(127, 0, 0, 1)), " ")
			}
		}
		t.Fatalf("%s: dynamic content not wired", endpoint)
		return ""
	}
	for endpoint, want := range map[string]string{
		"cache.clear":    "cleared=1",
		"stats.clear":    "cleared=2",
		"latency.clear":  "cleared=1",
		"querylog.clear": "cleared=1",
	} {
		if got := answer(endpoint); got != want {
			t.Errorf("%s answered %q, want %q", endpoint, got, want)
		}
		// A second clear finds nothing left.
		if got := answer(endpoint); got != "cleared=0" {
			t.Errorf("second %s answered %q, want %q", endpoint, got, "cleared=0")
		}
	}
}

// TestWireZoneDynamicContentDestructiveGate pins the gate↔registry pair
// for the destructive endpoints: every name in
// config.DestructiveCHAOSEndpoints must wire dynamic content onto its
// auto-appended zone rule.  A destructive registry entry the Zone
// middleware's gate does not know is a remotely invokable state mutation;
// the reverse (a gate name without a registry entry) merely blocks a
// harmless static answer.
func TestWireZoneDynamicContentDestructiveGate(t *testing.T) {
	rules := make([]config.ZoneRule, 0, len(config.DestructiveCHAOSEndpoints))
	for _, ep := range config.DestructiveCHAOSEndpoints {
		rules = append(rules, config.ZoneRule{Name: config.DefaultProjectName + "." + ep})
	}
	wireZoneDynamicContent(nil, rules, nil, nil)
	for _, r := range rules {
		if r.DynamicContent == nil {
			t.Errorf("%s: destructive endpoint has no registry entry — the loopback gate cannot cover it", r.Name)
		}
	}
}

// TestWireZoneDynamicContentRegistryMatchesAdvertised enumerates the runtime
// registry's key set against the advertised names (the reverse of the
// destructive-gate test above): a registry entry dropped from the advertised
// list loses its auto-appended zone rule and dies silently — queries REFUSED
// at the terminal with every test green.
func TestWireZoneDynamicContentRegistryMatchesAdvertised(t *testing.T) {
	registry := zoneDynamicContent(nil, func() error { return nil }, nil)
	want := map[string]bool{
		zdnsutil.Canonical(config.DefaultProjectName + ".stats"):       true,
		zdnsutil.Canonical(config.DefaultProjectName + ".stats.rcode"): true,
		zdnsutil.Canonical(config.DefaultProjectName + ".whoami"):      true,
		zdnsutil.Canonical(config.DefaultProjectName + ".trustanchor"): true,
	}
	for _, ep := range config.DestructiveCHAOSEndpoints {
		want[zdnsutil.Canonical(config.DefaultProjectName+"."+ep)] = true
	}
	if len(registry) != len(want) {
		t.Errorf("registry holds %d endpoints, advertised list names %d — a registry entry lost its advertised rule or vice versa", len(registry), len(want))
	}
	for name := range registry {
		if !want[name] {
			t.Errorf("registry endpoint %q is not in the advertised names — its zone rule was dropped from config/chaos.go", name)
		}
	}
	for name := range want {
		if _, ok := registry[name]; !ok {
			t.Errorf("advertised endpoint %q has no registry entry", name)
		}
	}
}

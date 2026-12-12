package server

import (
	"testing"
	"zjdns/config"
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
		{Name: "zjdns.cache.clear."},
		{Name: "ZJDNS.STATS.CLEAR"},
		{Name: "zjdns.Latency.clear."},
		{Name: "ZJDNS.querylog.clear"},
		{Name: "zjdns.dnscrypt.clear."},
	}
	wireZoneDynamicContent(nil, rules, nil)
	for _, r := range rules {
		if r.DynamicContent == nil {
			t.Errorf("%s: dynamic content not wired — the endpoint answers as a static rule", r.Name)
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
	wireZoneDynamicContent(nil, rules, nil)
	for _, r := range rules {
		if r.DynamicContent == nil {
			t.Errorf("%s: destructive endpoint has no registry entry — the loopback gate cannot cover it", r.Name)
		}
	}
}

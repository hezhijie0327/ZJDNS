package config

import (
	"testing"
)

// TestHasZoneRule_Canonical pins hasZoneRule's comparison: the built-in
// records (CHAOS, RESINFO, DDR) yield to an operator rule for the same
// name, and "same" is the name, not its spelling — a trailing dot or a case
// variant must not leave a dead duplicate of ours in the list.
func TestHasZoneRule_Canonical(t *testing.T) {
	cfg := &ServerConfig{Zone: []ZoneRule{{Name: "zjdns.Stats"}, {Name: DefaultProjectName + ".cache.clear"}}}
	for name, want := range map[string]bool{
		DefaultProjectName + ".stats":           true,
		"ZJDNS.STATS.":                          true,
		DefaultProjectName + ".cache.clear.":    true, // ours carry a trailing dot; the operator's need not
		DefaultProjectName + ".whoami":          false,
		DefaultProjectName + ".stats.subdomain": false,
	} {
		if got := hasZoneRule(cfg, name); got != want {
			t.Errorf("hasZoneRule(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestAddChaosRecord_OperatorRuleWinsInAnySpelling: an operator rule spelled
// without the trailing dot (or in another case) still suppresses the
// built-in record of the same name.
func TestAddChaosRecord_OperatorRuleWinsInAnySpelling(t *testing.T) {
	cfg := &ServerConfig{}
	for _, name := range []string{"version.bind", DefaultProjectName + ".stats", DefaultProjectName + ".cache.clear"} {
		cfg.Zone = append(cfg.Zone, ZoneRule{Name: name})
	}
	addChaosRecord(cfg)

	seen := make(map[string]int)
	for _, rule := range cfg.Zone {
		seen[rule.Name]++
	}
	for _, name := range []string{"version.bind", DefaultProjectName + ".stats", DefaultProjectName + ".stats.", DefaultProjectName + ".cache.clear", DefaultProjectName + ".cache.clear."} {
		if seen[name] > 1 {
			t.Errorf("rule %q appended %d times — the operator rule did not suppress the built-in one", name, seen[name])
		}
	}
	if seen[DefaultProjectName+".cache.clear."] != 0 {
		t.Errorf("built-in %q appended beside the operator's %q", DefaultProjectName+".cache.clear.", DefaultProjectName+".cache.clear")
	}
	// The built-ins the operator did not define are still there, each once.
	for _, name := range []string{"id.server", "hostname.bind", "version.server", DefaultProjectName + ".whoami", DefaultProjectName + ".stats.rcode"} {
		if seen[name] != 1 {
			t.Errorf("built-in rule %q present %d times, want 1", name, seen[name])
		}
	}
}

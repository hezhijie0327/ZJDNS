package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"zjdns/config"
)

// TestGenerateExampleConfigRoundTrip verifies the --generate-config output
// passes the full LoadConfig validation pipeline — the example must always be
// loadable, not just marshalled.
func TestGenerateExampleConfigRoundTrip(t *testing.T) {
	out, err := generateExampleConfig()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.example.json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("generated config fails LoadConfig: %v", err)
	}
	if len(cfg.Upstream) == 0 || len(cfg.Zone) == 0 || len(cfg.RuleSet) == 0 {
		t.Fatalf("generated config missing sections: upstream=%d zone=%d ruleset=%d",
			len(cfg.Upstream), len(cfg.Zone), len(cfg.RuleSet))
	}
}

// TestGenerateExampleConfigMatchesFile fails when the checked-in
// config.example.json has drifted from the generator: every config-surface
// change must go through `zjdns --generate-config > config.example.json`,
// so the example always covers every configurable knob.
func TestGenerateExampleConfigMatchesFile(t *testing.T) {
	out, err := generateExampleConfig()
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	want, err := os.ReadFile("../../../config.example.json")
	if err != nil {
		t.Fatalf("read config.example.json: %v", err)
	}
	// The CLI prints with fmt.Println — one trailing newline beyond the
	// generated text; compare trimmed so the check is about content.
	if trim := func(b []byte) string { return strings.TrimRight(string(b), "\n") }; trim(want) != trim([]byte(out)) {
		t.Fatal("config.example.json differs from `zjdns --generate-config` output — regenerate it")
	}
}

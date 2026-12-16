package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"zjdns/config"
)

// saveBuildIdentity snapshots the config identity and restores it when the
// test ends (ParseFlags rewrites it by design).
func saveBuildIdentity(t *testing.T) {
	t.Helper()
	origProject, origVersion := config.DefaultProjectName, config.DefaultVersion
	t.Cleanup(func() { config.DefaultProjectName, config.DefaultVersion = origProject, origVersion })
}

// TestParseFlags_AppliesBuildIdentityBeforeOutput pins the ordering: the
// link-time brand must be live before the first line any mode prints.
func TestParseFlags_AppliesBuildIdentityBeforeOutput(t *testing.T) {
	saveBuildIdentity(t)

	out, err := captureStdout(t, func() error {
		_, exitAfter, exitCode := ParseFlags([]string{"zjdns", "--version"}, Build{ProjectName: "brand-x", Version: "v9.9.9"})
		if !exitAfter || exitCode != 0 {
			t.Fatalf("exitAfter=%t exitCode=%d, want true/0", exitAfter, exitCode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "brand-x Server") {
		t.Errorf("--version output %q does not carry the build brand", out)
	}
	if config.DefaultProjectName != "brand-x" || config.DefaultVersion != "v9.9.9" {
		t.Errorf("config identity = %q/%q, want brand-x/v9.9.9", config.DefaultProjectName, config.DefaultVersion)
	}
}

// TestParseFlags_EmptyBuildKeepsDefaults: a caller that passes no identity
// (tests, embedding) must not blank the configured brand.
func TestParseFlags_EmptyBuildKeepsDefaults(t *testing.T) {
	origProject, origVersion := config.DefaultProjectName, config.DefaultVersion

	if _, _, _ = ParseFlags([]string{"zjdns"}, Build{}); config.DefaultProjectName != origProject || config.DefaultVersion != origVersion {
		t.Errorf("config identity changed to %q/%q with an empty Build", config.DefaultProjectName, config.DefaultVersion)
	}
}

// TestParseFlags_Check pins the config dry run: the generated example loads
// cleanly, the built-in defaults do too, an invalid config exits 1 without
// binding anything, and --check is an exclusive mode like --version.
func TestParseFlags_Check(t *testing.T) {
	saveBuildIdentity(t)

	example, err := generateExampleConfig()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		_, exitAfter, exitCode := ParseFlags([]string{"zjdns", "--check", "--config", path}, Build{})
		if !exitAfter || exitCode != 0 {
			t.Errorf("generated config: exitAfter=%t exitCode=%d, want true/0", exitAfter, exitCode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "configuration ok: "+path) {
		t.Errorf("--check output %q does not confirm %s", out, path)
	}

	out, err = captureStdout(t, func() error {
		_, exitAfter, exitCode := ParseFlags([]string{"zjdns", "--check"}, Build{})
		if !exitAfter || exitCode != 0 {
			t.Errorf("built-in defaults: exitAfter=%t exitCode=%d, want true/0", exitAfter, exitCode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "built-in defaults") {
		t.Errorf("--check without --config reported %q, want the built-in defaults", out)
	}

	bad := filepath.Join(t.TempDir(), "bad.json")
	invalid := `{"server":{"listeners":[{"proto":"quic","port":"53"}],"certificate":{"domain":"x.example","tls":{"self_signed":true}}},"upstreams":[{"proto":"recursive"}]}`
	if err := os.WriteFile(bad, []byte(invalid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, exitAfter, exitCode := ParseFlags([]string{"zjdns", "--check", "--config", bad}, Build{}); !exitAfter || exitCode != 1 {
		t.Errorf("invalid config: exitAfter=%t exitCode=%d, want true/1", exitAfter, exitCode)
	}

	if _, exitAfter, exitCode := ParseFlags([]string{"zjdns", "--check", "--version"}, Build{}); !exitAfter || exitCode != 1 {
		t.Errorf("--check --version: exitAfter=%t exitCode=%d, want true/1 (mutually exclusive)", exitAfter, exitCode)
	}
}

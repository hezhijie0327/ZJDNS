package config

import (
	"testing"
	"zjdns/internal/log"
)

// TestValidateLogLevelLeavesLoggerOnInvalidInput pins the validation order in
// validateLogLevel: an invalid level string fails WITHOUT mutating the global
// logger — side-effect-before-validation.
func TestValidateLogLevelLeavesLoggerOnInvalidInput(t *testing.T) {
	prev := log.Default.Level()
	defer log.Default.SetLevel(prev)

	cfg := &ServerConfig{}
	cfg.Server.LogLevel = "debug"
	if err := validateLogLevel(cfg); err != nil {
		t.Fatalf("valid level rejected: %v", err)
	}
	if log.Default.Level() < log.Debug {
		t.Fatalf("valid level not applied: %v", log.Default.Level())
	}
	// An invalid level must fail startup with the logger untouched.
	cfg.Server.LogLevel = "bogus"
	if err := validateLogLevel(cfg); err == nil {
		t.Fatal("invalid level accepted")
	}
	if log.Default.Level() < log.Debug {
		t.Fatalf("invalid level mutated the global logger before validating: %v", log.Default.Level())
	}
}

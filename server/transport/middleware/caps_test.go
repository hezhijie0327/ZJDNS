package middleware

// The 0x20 downgrade state machine lives on the CapsGuard middleware; this
// file keeps its pure-state test in-package.  The echo tests exercise the
// full composed Stack (server/transport/capsline_test.go).

import (
	"testing"
	"time"
	"zjdns/config"
	"zjdns/internal/lrumap"
)

// TestCapsDowngradePerAddress verifies the per-upstream 0x20 downgrade:
// after DefaultCapsGuardDowngradeAfter mismatches the address skips
// randomisation for the retry window instead of paying the doubled
// randomised-query + unrandomised-retry on every attempt.
func TestCapsDowngradePerAddress(t *testing.T) {
	m := &CapsGuard{downgrades: lrumap.New[string, *downgradeStat](16)}

	if m.capsDisabled("10.0.0.1:53") {
		t.Fatal("address disabled before any mismatch")
	}
	for range config.DefaultCapsGuardDowngradeAfter {
		if m.noteCapsMismatch("10.0.0.1:53") && !m.capsDisabled("10.0.0.1:53") {
			t.Fatal("threshold crossing did not disable the address")
		}
	}
	if !m.capsDisabled("10.0.0.1:53") {
		t.Fatalf("address not disabled after %d mismatches", config.DefaultCapsGuardDowngradeAfter)
	}
	if m.capsDisabled("10.0.0.2:53") {
		t.Fatal("downgrade leaked to an unrelated address")
	}
	// Expiry: a disabled address whose window elapsed must randomise again.
	st, _ := m.downgrades.Get("10.0.0.1:53")
	st.disabledUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if m.capsDisabled("10.0.0.1:53") {
		t.Fatal("address still disabled after the retry window elapsed")
	}
}

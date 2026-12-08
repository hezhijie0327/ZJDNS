package transport

// The 0x20 downgrade state machine is Stack-internal — this file keeps its
// pure-state test in-package; the echo tests live in capsline_test.go
// (transport_test, where the line packages' init registrations run).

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
	c := &Stack{capsDowngrades: lrumap.New[string, *capsDowngradeStat](16)}

	if c.capsDisabled("10.0.0.1:53") {
		t.Fatal("address disabled before any mismatch")
	}
	for range config.DefaultCapsGuardDowngradeAfter {
		if c.noteCapsMismatch("10.0.0.1:53") && !c.capsDisabled("10.0.0.1:53") {
			t.Fatal("threshold crossing did not disable the address")
		}
	}
	if !c.capsDisabled("10.0.0.1:53") {
		t.Fatalf("address not disabled after %d mismatches", config.DefaultCapsGuardDowngradeAfter)
	}
	if c.capsDisabled("10.0.0.2:53") {
		t.Fatal("downgrade leaked to an unrelated address")
	}
	// Expiry: a disabled address whose window elapsed must randomise again.
	st, _ := c.capsDowngrades.Get("10.0.0.1:53")
	st.disabledUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if c.capsDisabled("10.0.0.1:53") {
		t.Fatal("address still disabled after the retry window elapsed")
	}
}

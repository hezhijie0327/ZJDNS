package handler

import (
	"testing"
)

// TestPrefetchCooldownSemantics locks the cooldown contract the lrumap
// migration must preserve: first call wins, repeats inside the window lose,
// aged entries re-arm, and the qtype is part of the identity (an A prefetch
// must not suppress a concurrent AAAA prefetch for the same name).
func TestPrefetchCooldownSemantics(t *testing.T) {
	pc := NewPrefetchCooldown()
	const cooldown = int64(60_000_000_000) // 60s in nanoseconds
	now := int64(1_000_000_000_000)

	if !pc.ShouldStart("www.example.com.", 1, now, cooldown) {
		t.Fatal("first ShouldStart for a fresh key must win")
	}
	if pc.ShouldStart("www.example.com.", 1, now+1, cooldown) {
		t.Fatal("repeat inside the cooldown window must lose")
	}
	if !pc.ShouldStart("www.example.com.", 28, now+2, cooldown) {
		t.Fatal("a different qtype is a different key — its first call must win")
	}
	if pc.ShouldStart("www.example.com.", 28, now+3, cooldown) {
		t.Fatal("repeat of the second qtype inside its own window must lose")
	}
	if pc.ShouldStart("www.example.com.", 1, now+cooldown-1, cooldown) {
		t.Fatal("one nanosecond before expiry must still lose")
	}
	if !pc.ShouldStart("www.example.com.", 1, now+cooldown+1, cooldown) {
		t.Fatal("aged key must re-arm")
	}

	// Cleanup drops expired entries and keeps live ones: both keys are live
	// (A re-armed at now+cooldown+1, AAAA armed at now+2 — still inside its
	// window at now+cooldown+2, window is 60s).
	pc.Cleanup(now+cooldown+2, cooldown)
	if pc.Len() != 2 {
		t.Fatalf("both live entries survived the first cleanup, got %d", pc.Len())
	}
	// Age both past their windows: A armed at now+cooldown+1, AAAA at now+2.
	pc.Cleanup(now+3*cooldown, cooldown)
	if pc.Len() != 0 {
		t.Fatalf("Cleanup must drop the expired entries, got %d live", pc.Len())
	}
}

// TestPrefetchCooldownConcurrency races ShouldStart on one key: exactly one
// goroutine may win per cooldown window.
func TestPrefetchCooldownConcurrency(t *testing.T) {
	pc := NewPrefetchCooldown()
	const cooldown = int64(1_000_000_000)
	const workers = 8
	results := make(chan bool, workers)
	for range workers {
		go func() {
			results <- pc.ShouldStart("race.example.com.", 1, 1_000_000_000_000, cooldown)
		}()
	}
	wins := 0
	for range workers {
		if <-results {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("%d goroutines won the same cooldown window, want exactly 1", wins)
	}
}

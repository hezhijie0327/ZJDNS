package handler

import (
	"net/netip"
	"testing"
	"zjdns/edns"
)

// TestBuildPendingKeyZeroAlloc pins the zero-allocation pending key: the
// ECS source address rides the key as a comparable netip.Addr — the
// per-query String() a string key paid allocated on every leader join.
func TestBuildPendingKeyZeroAlloc(t *testing.T) {
	ecs := &edns.ECSOption{
		Family:       1,
		SourcePrefix: 24,
		Address:      netip.MustParseAddr("198.51.100.7").AsSlice(),
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = BuildPendingKey("www.example.com.", 1, 1, ecs, false)
	}); allocs != 0 {
		t.Fatalf("BuildPendingKey allocated %.0f times per run — the ECS address must ride the key as a value", allocs)
	}
	withNone := BuildPendingKey("www.example.com.", 1, 1, nil, true)
	withECS := BuildPendingKey("www.example.com.", 1, 1, ecs, false)
	if withNone == withECS {
		t.Fatal("an ECS option and no option must build distinct keys")
	}
	// Distinct addresses are distinct keys (the singleflight identity).
	other := &edns.ECSOption{Family: 1, SourcePrefix: 24, Address: netip.MustParseAddr("203.0.113.9").AsSlice()}
	if withECS == BuildPendingKey("www.example.com.", 1, 1, other, false) {
		t.Fatal("distinct ECS addresses collapsed into one pending key")
	}
}

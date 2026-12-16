package edns

import (
	"bytes"
	"testing"

	"codeberg.org/miekg/dns"
)

// algoSignalSink keeps the parse result reachable across the allocation probe.
var algoSignalSink *AlgoSignal

func TestParseAlgoSignal(t *testing.T) {
	if ParseAlgoSignal(nil) != nil {
		t.Error("nil message must yield no signal")
	}
	if ParseAlgoSignal(new(dns.Msg)) != nil {
		t.Error("option-free message must yield no signal")
	}

	msg := new(dns.Msg)
	msg.Pseudo = append(msg.Pseudo,
		&dns.DAU{AlgCode: []byte{8, 10, 13, 15}},
		&dns.DHU{AlgCode: []byte{2}},
		&dns.N3U{AlgCode: []byte{1}},
		&dns.SUBNET{}, // unrelated option must be skipped
	)
	sig := ParseAlgoSignal(msg)
	if sig == nil {
		t.Fatal("signal-carrying message parsed to nil")
	}
	if !bytes.Equal(sig.DAU, []byte{8, 10, 13, 15}) {
		t.Errorf("DAU = %v, want [8 10 13 15]", sig.DAU)
	}
	if !bytes.Equal(sig.DHU, []byte{2}) || !bytes.Equal(sig.N3U, []byte{1}) {
		t.Errorf("DHU = %v, N3U = %v", sig.DHU, sig.N3U)
	}
}

func TestAttachAlgoSignal(t *testing.T) {
	AttachAlgoSignal(nil, nil)          // must not panic
	AttachAlgoSignal(new(dns.Msg), nil) // nil signal is a no-op

	msg := new(dns.Msg)
	AttachAlgoSignal(msg, &AlgoSignal{DAU: []byte{8, 13}, DHU: []byte{2}, N3U: []byte{1}})
	if len(msg.Pseudo) != 3 {
		t.Fatalf("pseudo options = %d, want 3", len(msg.Pseudo))
	}
	if dau, ok := msg.Pseudo[0].(*dns.DAU); !ok || !bytes.Equal(dau.AlgCode, []byte{8, 13}) {
		t.Errorf("option[0] = %v, want DAU [8 13]", msg.Pseudo[0])
	}
	if _, ok := msg.Pseudo[1].(*dns.DHU); !ok {
		t.Errorf("option[1] = %v, want DHU", msg.Pseudo[1])
	}
	if _, ok := msg.Pseudo[2].(*dns.N3U); !ok {
		t.Errorf("option[2] = %v, want N3U", msg.Pseudo[2])
	}

	// A signal with no lists attaches nothing (§4.2.2 copies what was seen).
	msg2 := new(dns.Msg)
	AttachAlgoSignal(msg2, &AlgoSignal{})
	if len(msg2.Pseudo) != 0 {
		t.Fatalf("empty signal attached %d options, want 0", len(msg2.Pseudo))
	}
}

// TestParseAlgoSignal_NoOptionsAllocFree pins the hot-path contract: a
// query without DAU/DHU/N3U must not allocate — the eager `var sig` form
// heap-allocated the struct on every query (escape analysis: "moved to
// heap"), ~100 B per query at the profile's 13% alloc share.
func TestParseAlgoSignal_NoOptionsAllocFree(t *testing.T) {
	msg := &dns.Msg{Pseudo: []dns.RR{&dns.OPT{}}}
	// The noinline wrapper + package sink keep the returned value escaping,
	// so the eager `var sig` form's unconditional heap allocation cannot be
	// optimized away (a plain discarded call is dead-code-eliminated and
	// would read 0 allocs on the unfixed code too).
	if allocs := testing.AllocsPerRun(100, func() { algoSignalSink = algoSignalEscape(msg) }); allocs != 0 {
		t.Fatalf("ParseAlgoSignal allocated %.0f times for an option-free query, want 0", allocs)
	}
}

// TestUnionAlgoSignal pins RFC 6975 §4.2.1: the validating resolver's lists
// union with the stub's, an option the stub omitted stays omitted, and no
// stub signal means no advertisement (a MAY, and a measured breaker).
func TestUnionAlgoSignal(t *testing.T) {
	own := &AlgoSignal{DAU: []byte{3, 5, 7}, DHU: []byte{2}}
	if got := UnionAlgoSignal(nil, own); got != nil {
		t.Errorf("nil client signal unioned to %+v, want nil", got)
	}
	if got := UnionAlgoSignal(&AlgoSignal{}, own); got == nil || got.DAU != nil || got.DHU != nil || got.N3U != nil {
		t.Errorf("option-free client signal unioned to %+v, want an empty signal", got)
	}

	// (3, 5, 7) ∪ (7, 8) = (3, 5, 7, 8) — the RFC's own example shape: the
	// validator's list first, then every new stub code in stub order; codes
	// the validator already has, or repeats, are added once.
	sig := UnionAlgoSignal(&AlgoSignal{DAU: []byte{8, 7, 99, 8}, N3U: []byte{1}}, own)
	if want := []byte{3, 5, 7, 8, 99}; !bytes.Equal(sig.DAU, want) {
		t.Errorf("DAU union = %v, want %v", sig.DAU, want)
	}
	// An option the validator has no list for is passed through verbatim.
	if !bytes.Equal(sig.N3U, []byte{1}) || sig.DHU != nil {
		t.Errorf("N3U = %v (want [1] verbatim), DHU = %v (want nil — not sent by the stub)", sig.N3U, sig.DHU)
	}
}

//go:noinline
func algoSignalEscape(msg *dns.Msg) *AlgoSignal { return ParseAlgoSignal(msg) }

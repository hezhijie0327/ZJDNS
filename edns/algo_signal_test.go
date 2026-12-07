package edns

import (
	"bytes"
	"testing"

	"codeberg.org/miekg/dns"
)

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

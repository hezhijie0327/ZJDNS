package handler

import (
	"testing"
	"zjdns/internal/pool"

	"codeberg.org/miekg/dns"
)

// TestBuildQueryMsg_RandomID pins RFC 5452 §4.2: the outbound query ID must
// be unpredictable over the full 0-65535 range.  The fork's SetQuestion
// randomizes the ID for types it knows, but BuildQueryMsg owns the message —
// an ID set here covers every question shape, including the RFC3597
// fallback for types unknown to the fork (which used to carry ID 0).
func TestBuildQueryMsg_RandomID(t *testing.T) {
	question := Question{Name: "example.com.", Qtype: 65280, Qclass: dns.ClassINET} // private-use type — no fork RR constructor
	msgs := make([]*dns.Msg, 0, 32)
	defer func() {
		for _, msg := range msgs {
			pool.DefaultMessage.Put(msg)
		}
	}()
	seen := make(map[uint16]bool, 32)
	for range 32 {
		msg := BuildQueryMsg(nil, question, nil, true, false)
		msgs = append(msgs, msg)
		seen[msg.ID] = true
	}
	// 32 draws from a uniform 16-bit space produce well over 8 distinct IDs;
	// the pre-fix behavior (every build ID 0) yields exactly 1.
	if len(seen) < 8 {
		t.Fatalf("only %d distinct query IDs over 32 builds — the outbound ID is not randomized (RFC 5452 §4.2)", len(seen))
	}
}

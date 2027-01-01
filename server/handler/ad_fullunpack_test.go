package handler

import (
	"net/netip"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// TestEnsureFullUnpack_SkipsAlreadyParsedQuery pins the re-unpack gate: a
// fully parsed query with zero ARCOUNT has no section the chain could be
// missing, so the wire must not be parsed a second time — the old
// unconditional re-unpack cost one full parse per no-EDNS query (the
// dominant unpack allocation in the UDP profile).
func TestEnsureFullUnpack_SkipsAlreadyParsedQuery(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "already.parsed.test.", dns.TypeA)
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	if err := msg.Unpack(); err != nil {
		t.Fatal(err)
	}
	question := msg.Question[0]

	if err := EnsureFullUnpack(msg); err != nil {
		t.Fatal(err)
	}
	if msg.Question[0] != question {
		t.Error("EnsureFullUnpack re-parsed an already fully unpacked query")
	}
}

// TestEnsureFullUnpack_ReparsesWithAdditionalRecords pins the gate's
// positive branch: an additional section carrying anything beyond one bare
// OPT (here an OPT beside an A record, ARCOUNT=2) still re-parses — a
// mixed section is exactly the shape the bare-OPT fast path must not
// swallow.  (An option-bearing OPT is no control at all: its options land
// in Pseudo at the listener's parse and the gate skips on Pseudo alone.)
func TestEnsureFullUnpack_ReparsesWithAdditionalRecords(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "opt.test.", dns.TypeA)
	msg.Pseudo = append(msg.Pseudo, &dns.OPT{Hdr: dns.Header{Name: ".", Class: 1232}})
	msg.Extra = append(msg.Extra, &dns.A{
		Hdr:  dns.Header{Name: "host.opt.test.", TTL: 300, Class: dns.ClassINET},
		Addr: netip.MustParseAddr("192.0.2.1"),
	})
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	if err := msg.Unpack(); err != nil {
		t.Fatal(err)
	}
	if len(msg.Pseudo) != 0 {
		t.Fatal("control shape left Pseudo populated — not the gate's trigger state")
	}
	question := msg.Question[0]

	if err := EnsureFullUnpack(msg); err != nil {
		t.Fatal(err)
	}
	if msg.Question[0] == question {
		t.Error("EnsureFullUnpack skipped the re-unpack of a mixed additional section")
	}
}

// TestEnsureFullUnpack_SkipsBareOPT pins the bare-OPT fast path: a wire
// whose additional section is exactly one RDLEN-0 OPT (a stub's default
// EDNS line) is fully folded by the listener's parse — the fork folds the
// OPT state into UDPSize/Security/Version and leaves Pseudo empty because
// there are no options — so the gate's re-parse re-derives nothing.  The
// re-unpack here was half the per-query allocation profile
// (newRR/unpackQuestions) on the DO=0 cache-hit load.
func TestEnsureFullUnpack_SkipsBareOPT(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "bare.opt.test.", dns.TypeA)
	msg.Pseudo = append(msg.Pseudo, &dns.OPT{Hdr: dns.Header{Name: ".", Class: 1232}})
	if err := msg.Pack(); err != nil {
		t.Fatal(err)
	}
	if err := msg.Unpack(); err != nil {
		t.Fatal(err)
	}
	if msg.UDPSize == 0 {
		t.Fatal("listener parse did not fold the OPT — test premise broken")
	}
	question := msg.Question[0]

	if err := EnsureFullUnpack(msg); err != nil {
		t.Fatal(err)
	}
	if msg.Question[0] != question {
		t.Error("EnsureFullUnpack re-parsed a bare-OPT wire — the re-derivation buys nothing (UDPSize already folded)")
	}
}

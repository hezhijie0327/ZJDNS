package handler

import (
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
// positive branch: a wire advertising additional records (ARCOUNT > 0) may
// carry an OPT the chain needs, so the re-unpack still runs exactly as
// before the gate.
func TestEnsureFullUnpack_ReparsesWithAdditionalRecords(t *testing.T) {
	msg := dnsutil.SetQuestion(new(dns.Msg), "opt.test.", dns.TypeA)
	msg.Pseudo = append(msg.Pseudo, &dns.OPT{Hdr: dns.Header{Name: "."}})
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
	if msg.Question[0] == question {
		t.Error("EnsureFullUnpack skipped the re-unpack of a wire with additional records")
	}
}

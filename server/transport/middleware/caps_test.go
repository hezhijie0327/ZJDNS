package middleware

// The 0x20 downgrade state machine lives on the CapsGuard middleware; this
// file keeps its pure-state test in-package.  The echo tests exercise the
// full composed Stack (server/transport/capsline_test.go).

import (
	"context"
	"strings"
	"testing"
	"time"
	"zjdns/config"
	zdnsutil "zjdns/internal/dnsutil"
	"zjdns/internal/lrumap"
	"zjdns/server/transport"

	"codeberg.org/miekg/dns"
)

// fakeCapsLine captures the question AT the moment the composed line sees
// it (a snapshot, not the msg pointer — the middleware restores the
// original name on return) and echoes the question back, a compliant 0x20
// responder.
type fakeCapsLine struct {
	receivedRR   dns.RR
	receivedName string
	receivedType uint16
}

func (f *fakeCapsLine) Exchange(ctx context.Context, q *transport.Query) (*transport.Response, error) {
	f.receivedRR = q.Msg.Question[0]
	f.receivedName = q.Msg.Question[0].Header().Name
	f.receivedType = dns.RRToType(q.Msg.Question[0])
	resp := new(dns.Msg)
	zdnsutil.SetReply(resp, q.Msg)
	return &transport.Response{Msg: resp, Protocol: "test"}, nil
}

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

// TestCapsGuardRandomizesPrivateUseQtype pins randomization coverage for
// qtypes without a TypeToRR constructor (RFC 3597 private-use): a silently
// skipped randomization would serve those queries at bare 16-bit ID entropy
// — exactly the regression draft-vixie-dnsext-dns0x20-00 §6.3 warns the
// fallback must not allow.  ANY/AXFR never reach the transport (answered or
// rejected upstream of it), but client-issued private-use types do.
func TestCapsGuardRandomizesPrivateUseQtype(t *testing.T) {
	const privateQtype = uint16(65280) // RFC 3597 private-use range

	// A 30-letter name keeps the all-letters-unflipped outcome at 2^-30 —
	// the flip distribution itself is RandomizeCase's own tested behavior.
	original := "questioncase-randomization-probe.example.com."
	query := new(dns.Msg)
	zdnsutil.SetQuestionAny(query, original, privateQtype, dns.ClassINET)
	query.UDPSize = 4096

	server := &config.UpstreamServer{Address: "10.0.0.1:53", Defense: []string{config.DefenseCapsguard}}
	line := &fakeCapsLine{}
	m := NewCapsGuard(line)

	resp, err := m.Exchange(context.Background(), &transport.Query{Msg: query, Server: server})
	if err != nil || resp == nil {
		t.Fatalf("exchange failed: err=%v resp=%v", err, resp)
	}
	got := line.receivedRR
	if _, ok := got.(*dns.RFC3597); !ok {
		t.Fatalf("question not carried as an RFC3597 copy: got %T", got)
	}
	if line.receivedType != privateQtype {
		t.Fatalf("qtype not preserved: got %d", line.receivedType)
	}
	if name := line.receivedName; !strings.EqualFold(name, original) || name == original {
		t.Fatalf("question case not randomized: sent %q received %q", original, name)
	}
	// The caller may re-send msg (MQTYPE optionless retry, the next raced
	// upstream) — the original name must be restored after the call.
	if restored := query.Question[0].Header().Name; restored != original {
		t.Fatalf("original name not restored after the exchange: got %q", restored)
	}
}

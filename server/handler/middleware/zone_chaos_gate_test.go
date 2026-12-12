package middleware

import (
	"context"
	"net"
	"testing"
	"zjdns/config"
	"zjdns/server/handler"
	"zjdns/zone"

	"codeberg.org/miekg/dns"
)

// TestZone_DestructiveChaosGateFollowsBrandOverride pins the destructive
// CHAOS loopback gate to the RUNTIME brand.  The gate set must be built
// when the middleware is first exercised (after main has applied any
// `-X main.ProjectName` override), never at package init — a gate frozen
// with the compile-time brand lets a rebranded binary serve cache.flush /
// dnscrypt key-reset to remote clients.
func TestZone_DestructiveChaosGateFollowsBrandOverride(t *testing.T) {
	old := config.DefaultProjectName
	config.DefaultProjectName = "REBRAND"
	defer func() { config.DefaultProjectName = old }()

	evaluator := zone.New()
	if err := evaluator.LoadRules([]config.ZoneRule{
		{Name: "REBRAND.cache.clear.", Rcode: dns.RcodeSuccess},
	}); err != nil {
		t.Fatalf("LoadRules: %v", err)
	}

	nextCalled := false
	z := &Zone{evaluator: evaluator}
	h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		nextCalled = true
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{
		Req:      newMsg("REBRAND.cache.clear.", &dns.TXT{Hdr: dns.Header{Name: "REBRAND.cache.clear.", Class: dns.ClassCHAOS}}),
		ClientIP: net.ParseIP("192.0.2.1"), // TEST-NET-1: non-loopback
	})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if nextCalled {
		t.Fatal("destructive CHAOS endpoint fell through to dynamic content for a remote client — the loopback gate did not recognize the rebranded name")
	}
	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeRefused {
		t.Fatalf("rebranded destructive endpoint rcode = %v, want REFUSED", qctx.Res.Rcode)
	}
}

// TestZone_DestructiveChaosGateAllowsLoopback keeps the gate's positive
// side pinned: a loopback client is not REFUSED — the matched zone rule
// serves the endpoint (the registry's dynamic content replaces the
// placeholder at wiring time, so the synthetic response here is the
// no-registry stand-in).
func TestZone_DestructiveChaosGateAllowsLoopback(t *testing.T) {
	evaluator := zone.New()
	if err := evaluator.LoadRules([]config.ZoneRule{
		{Name: config.DefaultProjectName + ".cache.clear.", Rcode: dns.RcodeSuccess},
	}); err != nil {
		t.Fatalf("LoadRules: %v", err)
	}

	z := &Zone{evaluator: evaluator}
	h := z.Wrap(handler.QueryHandlerFunc(func(_ context.Context, qctx *handler.QueryContext) error {
		t.Error("a matched zone rule serves inside Zone — next must not run")
		return nil
	}))

	qctx := initQuestion(&handler.QueryContext{
		Req:      newMsg(config.DefaultProjectName+".cache.clear.", &dns.TXT{Hdr: dns.Header{Name: config.DefaultProjectName + ".cache.clear.", Class: dns.ClassCHAOS}}),
		ClientIP: net.ParseIP("127.0.0.1"),
	})
	if err := h.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	if qctx.Res == nil || qctx.Res.Rcode == dns.RcodeRefused {
		t.Fatalf("loopback client got rcode = %v, want the served endpoint (not REFUSED)", qctx.Res.Rcode)
	}
}

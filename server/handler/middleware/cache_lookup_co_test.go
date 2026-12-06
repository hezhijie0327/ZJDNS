// RFC 9824 §5.1 CO-bit serve gate and RFC 7871 §7.3.2 cache-hit ECS scope
// echo, exercised through buildCacheResponse via the CacheLookup chain.
package middleware

import (
	"context"
	"net/netip"
	"testing"
	"zjdns/cache"
	"zjdns/edns"
	"zjdns/server/handler"

	"codeberg.org/miekg/dns"
)

func soaFor(name string) []dns.RR {
	return []dns.RR{&dns.SOA{
		Hdr:    dns.Header{Name: name, Class: dns.ClassINET, TTL: 3600},
		Ns:     "ns." + name,
		Mbox:   "hostmaster." + name,
		Minttl: 60,
	}}
}

// cacheCore exposes the concrete *cache.Cache: SetWithMeta is deliberately
// outside the Store interface, so tests that seed metadata assert down.
func cacheCore(t *testing.T, store cache.Store) *cache.Cache {
	t.Helper()
	cc, ok := store.(*cache.Cache)
	if !ok {
		t.Fatal("testStore must wrap *cache.Cache")
	}
	return cc
}

func ecsOption(pref, scope uint8) *edns.ECSOption {
	return &edns.ECSOption{
		Family:       1,
		SourcePrefix: pref,
		ScopePrefix:  scope,
		Address:      netip.MustParseAddr("192.0.2.53").AsSlice(),
	}
}

// runCacheLookupQctx drives the Stats→CacheLookup chain with a caller-built
// QueryContext (the EDNS middleware's parse output is simulated by the
// caller — CacheLookup reads only qctx fields).
func runCacheLookupQctx(t *testing.T, store cache.Store, qctx *handler.QueryContext) *handler.QueryContext {
	t.Helper()
	next := handler.QueryHandlerFunc(func(_ context.Context, _ *handler.QueryContext) error { return nil })
	m := (&Stats{store: store}).Wrap((&CacheLookup{store: store}).Wrap(next))
	if err := m.ServeDNS(context.Background(), qctx); err != nil {
		t.Fatal(err)
	}
	return qctx
}

// TestCacheLookup_CompactRestoredNonCO pins RFC 9824 §5.1: a cached
// NXDOMAIN restored from a compact answer's NXNAME signal is served as
// NODATA (NOERROR, wire nibble included — legacy no-EDNS clients take the
// direct-wire fast path) to a client that did not signal CO.
func TestCacheLookup_CompactRestoredNonCO(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "gone.example.com."
	cacheCore(t, store).SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, nil, soaFor(name), nil, false, dns.RcodeNameError, cache.EntryMeta{CompactRestored: true})

	req := testQuery(t)
	req.Question[0].Header().Name = name
	req.UDPSize = 1232 // EDNS client without the CO bit
	qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
	}).InitQuestion())

	if qctx.Res == nil {
		t.Fatal("compact-restored entry not served")
	}
	if qctx.Res.Rcode != dns.RcodeSuccess {
		t.Fatalf("non-CO client served rcode %d — RFC 9824 §5.1 requires the NOERROR reset", qctx.Res.Rcode)
	}
	// The pre-packed wire nibble must be reset too (direct-wire serve path).
	if qctx.Res.Data == nil {
		t.Fatal("served response lost its pre-packed wire")
	}
	if nib := qctx.Res.Data[dns.MsgPrefixSize+3] & 0x0F; nib != 0 {
		t.Fatalf("wire rcode nibble = %d, want 0 (the fast path serves the wire verbatim)", nib)
	}
}

// TestCacheLookup_CompactRestoredCOClient: the same entry served to a
// CO-signaling client keeps NXDOMAIN (§5.1: CO clients accepted the
// NXNAME signal).
func TestCacheLookup_CompactRestoredCOClient(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "co.example.com."
	cacheCore(t, store).SetWithMeta(name, dns.TypeA, dns.ClassINET, nil, nil, soaFor(name), nil, false, dns.RcodeNameError, cache.EntryMeta{CompactRestored: true})

	req := testQuery(t)
	req.Question[0].Header().Name = name
	req.UDPSize = 1232
	req.CompactAnswers = true // CO signaled
	qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
	}).InitQuestion())

	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("CO client rcode = %v (resp %v), want NXDOMAIN preserved", qctx.Res, qctx.Res.Rcode)
	}
}

// TestCacheLookup_PlainNXDOMAINUnaffected: non-restored NXDOMAIN entries
// keep serving NXDOMAIN to every client — the gate keys on the entry mark,
// not the rcode alone.
func TestCacheLookup_PlainNXDOMAINUnaffected(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	name := "plain.example.com."
	store.Set(name, dns.TypeA, dns.ClassINET, nil, nil, soaFor(name), nil, false, dns.RcodeNameError)

	req := testQuery(t)
	req.Question[0].Header().Name = name
	req.UDPSize = 1232
	qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
		Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
	}).InitQuestion())

	if qctx.Res == nil || qctx.Res.Rcode != dns.RcodeNameError {
		t.Fatalf("plain NXDOMAIN rcode = %v, want NXDOMAIN for a non-CO client too", qctx.Res)
	}
}

// TestCacheLookup_ScopeEcho pins the RFC 7871 §7.3.2 cache-hit echo: the
// response carries the entry's stored authoritative scope (0 for a silent
// authoritative — never the client's hint), and only when the QUERY
// carried ECS.
func TestCacheLookup_ScopeEcho(t *testing.T) {
	store := testStore(t)
	defer func() { _ = store.Close() }()

	t.Run("stored scope echoed", func(t *testing.T) {
		name := "scoped.example.com."
		cacheCore(t, store).SetWithMeta(name, dns.TypeA, dns.ClassINET, ecsOption(24, 0), []dns.RR{testARecord("192.0.2.7")}, nil, nil, false, 0, cache.EntryMeta{Scope: 24})

		req := testQuery(t)
		req.Question[0].Header().Name = name
		qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
			Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
			ECSOpt:        ecsOption(24, 0),
			ECSFromClient: true,
		}).InitQuestion())

		if qctx.Res == nil {
			t.Fatal("entry not served")
		}
		if qctx.ECSOpt == nil || qctx.ECSOpt.ScopePrefix != 24 {
			t.Fatalf("cache-hit echo scope = %v, want the stored 24", qctx.ECSOpt)
		}
	})

	t.Run("silent authoritative echoes 0, never the client hint", func(t *testing.T) {
		name := "silent.example.com."
		store.Set(name, dns.TypeA, dns.ClassINET, ecsOption(24, 0), []dns.RR{testARecord("192.0.2.8")}, nil, nil, false, 0)

		req := testQuery(t)
		req.Question[0].Header().Name = name
		qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
			Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
			ECSOpt:        ecsOption(24, 8), // nonconformant client hint must not leak into the echo
			ECSFromClient: true,
		}).InitQuestion())

		if qctx.Res == nil {
			t.Fatal("entry not served")
		}
		if qctx.ECSOpt == nil || qctx.ECSOpt.ScopePrefix != 0 {
			t.Fatalf("silent-entry echo scope = %v, want 0 (RFC 7871 §7.3.1)", qctx.ECSOpt)
		}
	})

	t.Run("no client ECS: option untouched, none echoed", func(t *testing.T) {
		name := "noecs.example.com."
		defaultECS := ecsOption(24, 0)
		// Stored under the injected default-ECS key — the default flows to
		// lookups and outbound queries, never to the client echo.
		store.Set(name, dns.TypeA, dns.ClassINET, defaultECS, []dns.RR{testARecord("192.0.2.9")}, nil, nil, false, 0)

		req := testQuery(t)
		req.Question[0].Header().Name = name
		qctx := runCacheLookupQctx(t, store, (&handler.QueryContext{
			Req: req, Qname: name, Qtype: dns.TypeA, Qclass: dns.ClassINET, Protocol: "udp",
			ECSOpt: defaultECS, // default-ECS injection flows outbound only
		}).InitQuestion())

		if qctx.Res == nil {
			t.Fatal("entry not served")
		}
		if qctx.ECSOpt != defaultECS {
			t.Fatal("ECS-less query must keep the injected option untouched (no echo clone, no ECS in the response)")
		}
	})
}

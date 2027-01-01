package resolver

import (
	"context"
	"crypto"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"zjdns/cache"
	"zjdns/config"
	"zjdns/edns"
	"zjdns/server/resolver/dnssec"
	"zjdns/server/resolver/probe"
	transport "zjdns/server/transport"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

// timedMock records the arrival instant of every scripted query — the
// prefetch test reads the ORDER of arrivals, not just the counts.
type timedMock struct {
	mu       sync.Mutex
	arrivals map[string][]time.Time // "qname/qtype" -> arrival instants
	inner    nsScriptHandler
}

type forwardZone struct {
	name    string
	ksk     *dns.DNSKEY
	kskPriv crypto.Signer
	zsk     *dns.DNSKEY
	zskPriv crypto.Signer
}

func newForwardZone(t testing.TB, name string) *forwardZone {
	t.Helper()
	name = dnsutil.Canonical(dnsutil.Fqdn(name))
	ksk, kskPriv := genTestKey(name, dns.FlagSEP|dns.FlagZONE)
	zsk, zskPriv := genTestKey(name, dns.FlagZONE)
	return &forwardZone{name: name, ksk: ksk, kskPriv: kskPriv, zsk: zsk, zskPriv: zskPriv}
}

func (z *forwardZone) sign(t testing.TB, rrset []dns.RR, useKSK bool) *dns.RRSIG {
	t.Helper()
	signer, tag := z.zskPriv, z.zsk.KeyTag()
	if useKSK {
		signer, tag = z.kskPriv, z.ksk.KeyTag()
	}
	now := uint32(time.Now().Unix()) //nolint:gosec // G115: DNSSEC timestamp
	lbl := uint8(0)
	if canon := dnsutil.Canonical(rrset[0].Header().Name); canon != "." {
		lbl = uint8(dnsutil.Labels(canon)) //nolint:gosec // G115: label count fits in uint8
	}
	sig := &dns.RRSIG{
		Hdr:         dns.Header{Name: rrset[0].Header().Name, Class: dns.ClassINET, TTL: rrset[0].Header().TTL},
		TypeCovered: dns.RRToType(rrset[0]),
		Algorithm:   dns.ECDSAP256SHA256,
		Labels:      lbl,
		OrigTTL:     rrset[0].Header().TTL,
		Expiration:  now + 3600,
		Inception:   now - 3600,
		KeyTag:      tag,
		SignerName:  z.name,
	}
	if err := sig.Sign(signer, rrset, &dns.SignOption{}); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

func (z *forwardZone) dnskeyRRs(t testing.TB) []dns.RR {
	t.Helper()
	rrset := []dns.RR{z.ksk, z.zsk}
	return append(rrset, z.sign(t, rrset, true))
}

func (z *forwardZone) dsRRs(t testing.TB, child *forwardZone) []dns.RR {
	t.Helper()
	ds := child.ksk.ToDS(dns.SHA256)
	ds.Hdr.TTL = 3600
	rrset := []dns.RR{ds}
	return append(rrset, z.sign(t, rrset, false))
}

func (z *forwardZone) signedA(t testing.TB, name, ip string) []dns.RR {
	t.Helper()
	a := &dns.A{
		Hdr:  dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn(name)), Class: dns.ClassINET, TTL: 300},
		Addr: netip.MustParseAddr(ip),
	}
	return []dns.RR{a, z.sign(t, []dns.RR{a}, false)}
}

func (z *forwardZone) signedNSEC(t testing.TB, owner, next string, types ...uint16) []dns.RR {
	t.Helper()
	n := &dns.NSEC{
		Hdr:        dns.Header{Name: dnsutil.Canonical(dnsutil.Fqdn(owner)), Class: dns.ClassINET, TTL: 300},
		NextDomain: dnsutil.Canonical(dnsutil.Fqdn(next)),
		TypeBitMap: types,
	}
	return []dns.RR{n, z.sign(t, []dns.RR{n}, false)}
}

func newForwardDNSSECResolver(t testing.TB, client UpstreamClient, rootKSK *dns.DNSKEY, servers []config.UpstreamServer) *Resolver {
	t.Helper()
	ednsHandler, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	var cv *dnssec.CryptoValidator
	if rootKSK != nil {
		cv = dnssec.NewCryptoValidator(store)
		cv.SetRootKeys([]*dns.DNSKEY{rootKSK})
	}
	r, err := New(&Config{
		QueryClient: client,
		Crypto:      cv,
		EDNS:        ednsHandler,
		BuildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			m := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
			m.RecursionDesired = rd
			m.CheckingDisabled = q.CD
			m.Security = true
			return m
		},
		Cache: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.ConfigureServers(servers)
	return r
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	out := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		out[i] = rr.Clone()
	}
	return out
}

func makeForwardMock(t testing.TB, root, signed *forwardZone, strip bool, seenCD *atomic.Bool) nsScriptHandler {
	t.Helper()
	rootDNSKEY := root.dnskeyRRs(t)
	signedDS := root.dsRRs(t, signed)
	signedDNSKEY := signed.dnskeyRRs(t)
	signedA := signed.signedA(t, "www.signed.", "192.0.2.1")
	apexA := signed.signedA(t, "signed.", "192.0.2.10")
	unsignedNoDS := root.signedNSEC(t, "unsigned.", "zzz.", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
	nxProof := signed.signedNSEC(t, "signed.", "zzz.signed.", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)

	return func(ctx context.Context, msg *dns.Msg) *transport.Result {
		if seenCD != nil {
			seenCD.Store(msg.CheckingDisabled)
		}
		qname := dnsutil.Canonical(msg.Question[0].Header().Name)
		qtype := dns.RRToType(msg.Question[0])
		resp := &dns.Msg{Rcode: dns.RcodeSuccess}
		// Deliberately keep AD=0 to simulate a non-validating upstream like 223.5.5.5.
		dnsutil.SetQuestion(resp, qname, qtype)

		switch {
		case qname == "." && qtype == dns.TypeDNSKEY:
			resp.Answer = cloneRRs(rootDNSKEY)
		case qname == "signed." && qtype == dns.TypeDS:
			resp.Answer = cloneRRs(signedDS)
		case qname == "signed." && qtype == dns.TypeDNSKEY:
			resp.Answer = cloneRRs(signedDNSKEY)
		case qname == "signed." && qtype == dns.TypeA:
			if strip {
				resp.Answer = []dns.RR{apexA[0].Clone()} // RRSIG stripped
			} else {
				resp.Answer = cloneRRs(apexA)
			}
		case qname == "www.signed." && qtype == dns.TypeA:
			if strip {
				resp.Answer = []dns.RR{signedA[0].Clone()} // RRSIG stripped
			} else {
				resp.Answer = cloneRRs(signedA)
			}
		case qname == "bogus.signed." && qtype == dns.TypeA:
			tampered := &dns.A{Hdr: dns.Header{Name: "bogus.signed.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.99")}
			resp.Answer = []dns.RR{tampered, signedA[1].Clone()}
		case qname == "nx.signed." && qtype == dns.TypeA:
			resp.Rcode = dns.RcodeNameError
			if !strip {
				resp.Ns = cloneRRs(nxProof) // stripped: no denial proof at all
			}
		case qname == "unsigned." && qtype == dns.TypeDS:
			resp.Ns = cloneRRs(unsignedNoDS)
		case qname == "www.unsigned." && qtype == dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{Hdr: dns.Header{Name: "www.unsigned.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("192.0.2.2")}}
		}
		return &transport.Result{Response: resp}
	}
}

func TestForwardDNSSEC_ValidatesNonValidatingUpstream(t *testing.T) {
	root := newForwardZone(t, ".")
	signed := newForwardZone(t, "signed.")
	// atomic: the mock runs on the validation fan-out goroutines, which
	// the warm-up prefetch can outlive past r.Query's return — a plain
	// bool is a data race against this read.
	var sawCD atomic.Bool
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"223.5.5.5:53": makeForwardMock(t, root, signed, false, &sawCD),
	}}
	r := newForwardDNSSECResolver(t, client, root.ksk, []config.UpstreamServer{
		{Address: "223.5.5.5:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
	})

	// 1. Signed answer from AD=0 upstream validates cryptographically -> Validated=true, CryptoValidated=true.
	qr := r.Query(context.Background(), Question{Name: "www.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil || !qr.Validated || !qr.CryptoValidated {
		t.Fatalf("signed forward query: err=%v validated=%t crypto=%t, want nil/true/true", qr.Err, qr.Validated, qr.CryptoValidated)
	}
	if !sawCD.Load() {
		t.Error("validating forward query must set CD=1 per RFC 6840 §5.9")
	}

	// 2. Signed NXDOMAIN validates cryptographically and populates DenialProof for RFC 8198.
	qrNX := r.Query(context.Background(), Question{Name: "nx.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrNX.Err != nil || qrNX.Rcode != dns.RcodeNameError || !qrNX.Validated || !qrNX.CryptoValidated || len(qrNX.DenialProof) == 0 {
		t.Fatalf("signed forward NXDOMAIN: err=%v rcode=%d val=%t crypto=%t proof=%d",
			qrNX.Err, qrNX.Rcode, qrNX.Validated, qrNX.CryptoValidated, len(qrNX.DenialProof))
	}

	// 3. Provably unsigned domain passes as insecure (AD=0, EDE=0, cacheable).
	qrU := r.Query(context.Background(), Question{Name: "www.unsigned.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrU.Err != nil || qrU.Validated || qrU.DNSSECEDE != 0 || !DNSSECCacheable(qrU.Validated, qrU.DNSSECEDE) {
		t.Fatalf("unsigned forward query: err=%v val=%t ede=%d", qrU.Err, qrU.Validated, qrU.DNSSECEDE)
	}

	// 4. Bogus answer with enforce=true & CD=0 is blocked with DNSSECError + EDE.
	qrBogus := r.Query(context.Background(), Question{Name: "bogus.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrBogus.Err == nil {
		t.Fatal("bogus forward query under enforce=true must return error")
	}
	var dnssecErr *DNSSECError
	if !errors.As(qrBogus.Err, &dnssecErr) || qrBogus.DNSSECEDE == 0 {
		t.Fatalf("expected DNSSECError with non-zero EDE, got err=%v ede=%d", qrBogus.Err, qrBogus.DNSSECEDE)
	}

	// 5. Same bogus domain with CD=1 returns full response, Validated=false, uncacheable EDE (RFC 4035 §5.5).
	qrCD := r.Query(context.Background(), Question{Name: "bogus.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET, CD: true}, nil)
	if qrCD.Err != nil || len(qrCD.Answer) == 0 || qrCD.Validated || DNSSECCacheable(qrCD.Validated, qrCD.DNSSECEDE) {
		t.Fatalf("CD=1 bogus query: err=%v ans=%d val=%t ede=%d", qrCD.Err, len(qrCD.Answer), qrCD.Validated, qrCD.DNSSECEDE)
	}
}

func TestForwardDNSSEC_PerUpstreamEnforceAndFailover(t *testing.T) {
	root := newForwardZone(t, ".")
	signed := newForwardZone(t, "signed.")

	// Per-upstream enforce=false serves stripped answer unvalidated & uncacheable.
	clientOff := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"223.5.5.5:53": makeForwardMock(t, root, signed, true, nil),
	}}
	rOff := newForwardDNSSECResolver(t, clientOff, root.ksk, []config.UpstreamServer{
		{Address: "223.5.5.5:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(false)},
	})
	qrOff := rOff.Query(context.Background(), Question{Name: "www.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrOff.Err != nil || len(qrOff.Answer) != 1 || qrOff.Validated || DNSSECCacheable(qrOff.Validated, qrOff.DNSSECEDE) {
		t.Fatalf("enforce=false stripped answer: err=%v ans=%d val=%t ede=%d", qrOff.Err, len(qrOff.Answer), qrOff.Validated, qrOff.DNSSECEDE)
	}
	// A served answer names its cause like a rejected one does: the default
	// (non-enforcing) configuration is where an operator meets these EDEs.
	// A host name under the zone reads as NSEC Missing, not RRSIGs Missing:
	// proving the name is inside the zone needs a denial of DS for it, and
	// the stripping upstream returned no NSEC for that either.
	if qrOff.DNSSECEDE != dns.ExtendedErrorNSECMissing || qrOff.DNSSECEDEText != edeTextProofStripped {
		t.Fatalf("enforce=false stripped answer: ede=%d text=%q, want EDE 12 with the stripping hint", qrOff.DNSSECEDE, qrOff.DNSSECEDEText)
	}
	// At the zone apex the keys are already at hand, so the missing
	// signature is the verdict.
	qrApex := rOff.Query(context.Background(), Question{Name: "signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrApex.Err != nil || qrApex.Validated || qrApex.DNSSECEDE != dns.ExtendedErrorRRSIGsMissing || qrApex.DNSSECEDEText != edeTextRRSIGsStripped {
		t.Fatalf("enforce=false stripped apex answer: err=%v val=%t ede=%d text=%q, want EDE 10 with the stripping hint", qrApex.Err, qrApex.Validated, qrApex.DNSSECEDE, qrApex.DNSSECEDEText)
	}

	// A stripped denial reads as NSEC Missing too and carries the same hint.
	qrNX := rOff.Query(context.Background(), Question{Name: "nx.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrNX.Err != nil || qrNX.Rcode != dns.RcodeNameError || qrNX.Validated {
		t.Fatalf("enforce=false stripped denial: err=%v rcode=%d val=%t", qrNX.Err, qrNX.Rcode, qrNX.Validated)
	}
	if qrNX.DNSSECEDE != dns.ExtendedErrorNSECMissing || qrNX.DNSSECEDEText != edeTextProofStripped {
		t.Fatalf("enforce=false stripped denial: ede=%d text=%q, want EDE 12 with the stripping hint", qrNX.DNSSECEDE, qrNX.DNSSECEDEText)
	}

	// Multi-upstream race: enforced stripped upstream is rejected; healthy peer wins with Validated=true.
	clientMix := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": makeForwardMock(t, root, signed, true, nil),
		"10.0.0.2:53": makeForwardMock(t, root, signed, false, nil),
	}}
	rMix := newForwardDNSSECResolver(t, clientMix, root.ksk, []config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
		{Address: "10.0.0.2:53", Protocol: config.ProtoUDP, DNSSECEnforce: new(true)},
	})
	qrMix := rMix.Query(context.Background(), Question{Name: "www.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qrMix.Err != nil || !qrMix.Validated || qrMix.Server != "10.0.0.2:53" {
		t.Fatalf("multi-upstream failover: err=%v val=%t server=%s, want nil/true/10.0.0.2:53", qrMix.Err, qrMix.Validated, qrMix.Server)
	}
}

func TestForwardDNSSEC_PropagatesCDWhenNotValidating(t *testing.T) {
	// Without trust anchors (local validation disabled), forward queries must
	// NOT force CD=1 — they propagate the client's CD bit (RFC 4035 §3.2.2).
	for _, clientCD := range []bool{false, true} {
		var sawCD bool
		client := &fakeNSClient{handlers: map[string]nsScriptHandler{
			"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
				sawCD = msg.CheckingDisabled
				return nsReply(msg, dns.RcodeNameError)
			},
		}}
		r := newForwardDNSSECResolver(t, client, nil, []config.UpstreamServer{
			{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
		})
		_ = r.Query(context.Background(), Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, CD: clientCD}, nil)
		if sawCD != clientCD {
			t.Errorf("non-validating forwarder clientCD=%t: outbound CD=%t, want %t", clientCD, sawCD, clientCD)
		}
	}
}

// TestConfigureServers_WarmsRootKeys pins the background root-DNSKEY
// prefetch: ConfigureServers must fire the warm-up so the first signed
// query no longer pays the cold fetch inside its validation (on real
// networks that fetch is a UDP truncation plus a TCP fallback — measured
// ~2 s against a distant upstream).
func TestConfigureServers_WarmsRootKeys(t *testing.T) {
	root := newForwardZone(t, ".")
	signed := newForwardZone(t, "signed.")
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": makeForwardMock(t, root, signed, false, nil),
	}}
	r := newForwardDNSSECResolver(t, client, root.ksk, []config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
	})

	// The warm-up is asynchronous — poll until the root keys land in the
	// validator's cache (bounded, so a regression fails fast instead of
	// hanging the suite).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if keys := r.validator.Crypto.ZoneKeys("."); len(keys) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ConfigureServers did not warm the root DNSKEY set — the first signed query pays the cold fetch (~2 s on real networks)")
}

// TestConfigureServers_ProbesUpstreamLatency pins the hedge's ranking
// input: ConfigureServers must measure the configured upstream addresses
// into ip_latency — the hedge's latency-ranked launch (planHedge) reads
// that table, but no writer ever measured an upstream, so a pure-forward
// deployment silently degraded the ranking to rotation while the hedge
// hold still delayed wave-2 primaries.
func TestConfigureServers_ProbesUpstreamLatency(t *testing.T) {
	// RFC 6666 discard-only addresses: public to probeableIP, so the gate
	// admits them and the seam keeps the test hermetic (no real dial).
	probe1 := netip.MustParseAddr("100::1").String()
	probe2 := netip.MustParseAddr("100::2").String()
	restored := probe.ProbeOneUpstream
	probe.ProbeOneUpstream = func(ctx context.Context, ip net.IP) (time.Duration, bool) {
		return 30 * time.Millisecond, true
	}
	t.Cleanup(func() { probe.ProbeOneUpstream = restored })

	root := newForwardZone(t, ".")
	signed := newForwardZone(t, "signed.")
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": makeForwardMock(t, root, signed, false, nil),
	}}
	store := cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)
	t.Cleanup(func() { _ = store.Close() })
	cv := dnssec.NewCryptoValidator(store)
	cv.SetRootKeys([]*dns.DNSKEY{root.ksk})
	ednsHandler, err := edns.NewHandler(config.ECSConfig{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := New(&Config{
		QueryClient: client,
		Crypto:      cv,
		EDNS:        ednsHandler,
		BuildMsg: func(q Question, ecs *edns.ECSOption, rd, secure bool) *dns.Msg {
			m := dnsutil.SetQuestion(new(dns.Msg), dnsutil.Fqdn(q.Name), q.Qtype)
			m.Security = true
			return m
		},
		Cache: store,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.ConfigureServers([]config.UpstreamServer{
		{Address: "[" + probe1 + "]:53", Protocol: config.ProtoUDP},
		{Address: "[" + probe2 + "]:53", Protocol: config.ProtoUDP},
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := store.Latency(probe1); ok {
			if _, ok := store.Latency(probe2); ok {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("ConfigureServers never measured the upstream addresses — the hedge ranking has no input")
}

func (m *timedMock) record(key string) {
	m.mu.Lock()
	m.arrivals[key] = append(m.arrivals[key], time.Now())
	m.mu.Unlock()
}

func (m *timedMock) handler() nsScriptHandler {
	return func(ctx context.Context, msg *dns.Msg) *transport.Result {
		if len(msg.Question) > 0 {
			m.record(dnsutil.Canonical(msg.Question[0].Header().Name) + "/" + dns.TypeToString[dns.RRToType(msg.Question[0])])
		}
		// Model a real upstream RTT on the main question so the prefetch has
		// an in-flight window to fire inside.
		if len(msg.Question) > 0 && dnsutil.Canonical(msg.Question[0].Header().Name) == "www.signed." && dns.RRToType(msg.Question[0]) == dns.TypeA {
			select {
			case <-time.After(300 * time.Millisecond):
			case <-ctx.Done():
				return &transport.Result{Error: ctx.Err()}
			}
		}
		return m.inner(ctx, msg)
	}
}

// TestQuery_PrefetchesChainDuringMainQuery pins the parallel DS fetch: the
// chain walk for the question's parent zone must be issued WHILE the main
// query is in flight, not after the answer lands — the cold forward
// validation otherwise serializes the delegation depth behind the client's
// critical path (one extra upstream round trip per signed level).
func TestQuery_PrefetchesChainDuringMainQuery(t *testing.T) {
	root := newForwardZone(t, ".")
	signed := newForwardZone(t, "signed.")
	mock := &timedMock{arrivals: map[string][]time.Time{}, inner: makeForwardMock(t, root, signed, false, nil)}
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": mock.handler(),
	}}
	r := newForwardDNSSECResolver(t, client, root.ksk, []config.UpstreamServer{
		{Address: "10.0.0.1:53", Protocol: config.ProtoUDP},
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	qr := r.Query(ctx, Question{Name: "www.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
	if qr.Err != nil {
		t.Fatalf("unexpected error: %v", qr.Err)
	}
	// Let the prefetch goroutine settle (the main query is back; the
	// background walk may still be finishing its fetches).
	time.Sleep(300 * time.Millisecond)

	mock.mu.Lock()
	mainArrivals := mock.arrivals["www.signed./A"]
	signedDS := mock.arrivals["signed./DS"]
	signedDNSKEY := mock.arrivals["signed./DNSKEY"]
	mock.mu.Unlock()

	if len(mainArrivals) == 0 || len(signedDS) == 0 || len(signedDNSKEY) == 0 {
		t.Fatalf("missing arrivals: main=%d signed/DS=%d signed/DNSKEY=%d", len(mainArrivals), len(signedDS), len(signedDNSKEY))
	}
	// The parent-zone chain fetches must have been issued no later than the
	// main query finishing (the prefetch fires while the A query is in
	// flight); under the old serial shape the first chain fetch lands only
	// AFTER the main A returns.  The main query holds 300ms — a chain fetch
	// landing inside that window is the parallel prefetch.
	for key, arrs := range map[string][]time.Time{"signed./DS": signedDS, "signed./DNSKEY": signedDNSKEY} {
		for _, ts := range arrs {
			if ts.After(mainArrivals[0].Add(300 * time.Millisecond)) {
				t.Fatalf("%s landed %v after the main query was sent — the prefetch did not fire in parallel", key, ts.Sub(mainArrivals[0]))
			}
		}
	}
}

// BenchmarkForwardDNSSECMissLatency measures the cold signed-domain miss
// end to end through the real resolver against a scripted upstream that
// answers the FULL DNSSEC surface (root DNSKEY, TLD DS/DNSKEY, zone
// DS/DNSKEY, signed answer) with a 50 ms simulated RTT per query.  This is
// the closed-loop latency baseline the real-network A/B cannot provide
// (upstream mirror drift): serial validation fetches show up here as
// multiples of the 50 ms RTT.
func BenchmarkForwardDNSSECMissLatency(b *testing.B) {
	root := newForwardZone(b, ".")
	signed := newForwardZone(b, "signed.")
	mock := &timedMock{arrivals: map[string][]time.Time{}, inner: makeForwardMock(b, root, signed, false, nil)}
	client := &fakeNSClient{handlers: map[string]nsScriptHandler{
		"10.0.0.1:53": func(ctx context.Context, msg *dns.Msg) *transport.Result {
			if len(msg.Question) > 0 && dnsutil.Canonical(msg.Question[0].Header().Name) == "www.signed." && dns.RRToType(msg.Question[0]) == dns.TypeA {
				select {
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
					return &transport.Result{Error: ctx.Err()}
				}
			}
			return mock.inner(ctx, msg)
		},
	}}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		// Each iteration is a cold miss: fresh resolver, empty caches.
		r := newForwardDNSSECResolver(b, client, root.ksk, []config.UpstreamServer{
			{Address: "10.0.0.1:53", Protocol: config.ProtoUDP, SkipCache: true},
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		b.StartTimer()
		qr := r.Query(ctx, Question{Name: "www.signed.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil)
		b.StopTimer()
		cancel()
		if qr.Err != nil {
			b.Fatalf("query failed: %v", qr.Err)
		}
	}
}

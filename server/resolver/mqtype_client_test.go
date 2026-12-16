package resolver

import (
	"net/netip"
	"slices"
	"testing"
	"zjdns/cache"
	"zjdns/config"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
)

func mqTestMsg() *dns.Msg {
	msg := new(dns.Msg)
	msg.Question = []dns.RR{&dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET}}}
	return msg
}

func mqA(ip string) *dns.A {
	return &dns.A{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

func mqAAAA(ip string) *dns.AAAA {
	return &dns.AAAA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr(ip)}
}

// TestAttachMQType_Subtraction verifies the attach rule: configured types
// minus the primary QTYPE, attached only when the remainder is non-empty.
func TestAttachMQType_Subtraction(t *testing.T) {
	cases := []struct {
		name    string
		mqtype  []uint16
		primary uint16
		want    []uint16 // nil = no option
	}{
		{"A query bundles AAAA", []uint16{dns.TypeA, dns.TypeAAAA}, dns.TypeA, []uint16{dns.TypeAAAA}},
		{"AAAA query bundles A", []uint16{dns.TypeA, dns.TypeAAAA}, dns.TypeAAAA, []uint16{dns.TypeA}},
		{"no remainder", []uint16{dns.TypeA}, dns.TypeA, nil},
		{"unconfigured", nil, dns.TypeA, nil},
		{"meta primary skipped", []uint16{dns.TypeA, dns.TypeAAAA}, dns.TypeANY, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := mqTestMsg()
			attachMQType(msg, tc.mqtype, tc.primary)
			if tc.want == nil {
				if len(msg.Pseudo) != 0 {
					t.Fatalf("expected no MQTYPE-Query, got %v", msg.Pseudo)
				}
				return
			}
			var mq *dns.MQQUERY
			for _, rr := range msg.Pseudo {
				if q, ok := rr.(*dns.MQQUERY); ok {
					mq = q
				}
			}
			if mq == nil {
				t.Fatalf("expected an MQTYPE-Query, got %v", msg.Pseudo)
			}
			if len(mq.Types) != len(tc.want) || mq.Types[0] != tc.want[0] {
				t.Fatalf("types = %v, want %v", mq.Types, tc.want)
			}
		})
	}
}

// TestParseMQResponse_Valid returns the single MQTYPE-Response.
func TestParseMQResponse_Valid(t *testing.T) {
	resp := mqTestMsg()
	resp.Pseudo = append(resp.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}})
	mqr, invalid := parseMQResponse(resp)
	if invalid || mqr == nil || len(mqr.Types) != 1 || mqr.Types[0] != dns.TypeAAAA {
		t.Fatalf("valid response misparsed: mqr=%v invalid=%t", mqr, invalid)
	}
}

// TestParseMQResponse_Absent reports unsupported, not invalid.
func TestParseMQResponse_Absent(t *testing.T) {
	resp := mqTestMsg()
	mqr, invalid := parseMQResponse(resp)
	if invalid || mqr != nil {
		t.Fatalf("absent option misparsed: mqr=%v invalid=%t", mqr, invalid)
	}
}

// TestParseMQResponse_MQQueryInResponse — §3.5: an MQTYPE-Query in a
// response means the extension is unsupported.
func TestParseMQResponse_MQQueryInResponse(t *testing.T) {
	resp := mqTestMsg()
	resp.Pseudo = append(resp.Pseudo, &dns.MQQUERY{Types: []uint16{dns.TypeAAAA}})
	mqr, invalid := parseMQResponse(resp)
	if invalid || mqr != nil {
		t.Fatalf("MQTYPE-Query in response misparsed: mqr=%v invalid=%t", mqr, invalid)
	}
}

// TestParseMQResponse_Duplicate — §3.5: a duplicated MQTYPE-Response
// invalidates the answer.
func TestParseMQResponse_Duplicate(t *testing.T) {
	resp := mqTestMsg()
	resp.Pseudo = append(resp.Pseudo,
		&dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}},
		&dns.MQRESPONSE{Types: []uint16{dns.TypeHTTPS}})
	_, invalid := parseMQResponse(resp)
	if !invalid {
		t.Fatal("duplicated MQTYPE-Response not flagged invalid")
	}
}

// TestParseMQResponse_QTxDuplicatesPrimary — §3.5: a QTx duplicating the
// primary QTYPE invalidates the answer.
func TestParseMQResponse_QTxDuplicatesPrimary(t *testing.T) {
	resp := mqTestMsg()
	resp.Pseudo = append(resp.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeA}})
	_, invalid := parseMQResponse(resp)
	if !invalid {
		t.Fatal("QTx duplicating the primary not flagged invalid")
	}
}

// TestParseMQResponse_QTxDuplicate — §3.5: duplicated QTx values invalidate
// the answer.
func TestParseMQResponse_QTxDuplicate(t *testing.T) {
	resp := mqTestMsg()
	resp.Pseudo = append(resp.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA, dns.TypeAAAA}})
	_, invalid := parseMQResponse(resp)
	if !invalid {
		t.Fatal("duplicated QTx not flagged invalid")
	}
}

// TestStripMQBundled strips merged types + their RRSIGs regardless of owner
// or type: a server-side MQTYPE merge returns bundled records on the whole
// CNAME chain, and the client asked only for the primary type — chain
// records must not leak either (regression: A query returned AAAA on CNAME
// targets).  Exercised across representative type combinations.
func TestStripMQBundled(t *testing.T) {
	sig := &dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeAAAA, OrigTTL: 300}
	answer := []dns.RR{
		mqA("192.0.2.1"),
		mqAAAA("2001:db8::1"),
		sig,
		&dns.CNAME{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Target: "www.example.net."},
		&dns.AAAA{Hdr: dns.Header{Name: "www.example.net.", Class: dns.ClassINET, TTL: 300}, Addr: netip.MustParseAddr("2001:db8::2")}, // chain target record — different owner
		&dns.MX{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Preference: 10, Mx: "mail.example.net."},
		&dns.MX{Hdr: dns.Header{Name: "mail.example.net.", Class: dns.ClassINET, TTL: 300}, Preference: 10, Mx: "mx1.example.net."}, // chain target
		&dns.TXT{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Txt: []string{"v=spf1"}},
		&dns.SRV{Hdr: dns.Header{Name: "_sip._tcp.example.com.", Class: dns.ClassINET, TTL: 300}, Priority: 10, Weight: 5, Port: 5060, Target: "sip.example.net."},
	}
	cases := []struct {
		name   string
		bundle []uint16
		want   int // surviving records
	}{
		{"A+AAAA", []uint16{dns.TypeAAAA}, 6},                                 // A, CNAME, MX×2, TXT, SRV
		{"A+AAAA+MX", []uint16{dns.TypeAAAA, dns.TypeMX}, 4},                  // A, CNAME, TXT, SRV
		{"A+AAAA+MX+TXT", []uint16{dns.TypeAAAA, dns.TypeMX, dns.TypeTXT}, 3}, // A, CNAME, SRV
		{"MX+AAAA", []uint16{dns.TypeAAAA}, 6},                                // MX not bundled — A, CNAME, MX×2, TXT, SRV
		{"A+AAAA+TXT", []uint16{dns.TypeAAAA, dns.TypeTXT}, 5},                // A, CNAME, MX×2, SRV
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// stripMQBundled filters in place — clone per case so the table
			// rows do not pollute each other.
			out := stripMQBundled(slices.Clone(answer), tc.bundle)
			if len(out) != tc.want {
				t.Fatalf("stripped answer = %d records, want %d", len(out), tc.want)
			}
			strip := make(map[uint16]struct{}, len(tc.bundle))
			for _, t := range tc.bundle {
				strip[t] = struct{}{}
			}
			for _, rr := range out {
				if _, ok := strip[dns.RRToType(rr)]; ok {
					t.Fatalf("bundled type %s survived strip at owner %q", dns.TypeToString[dns.RRToType(rr)], rr.Header().Name)
				}
			}
		})
	}
}

// TestWarmFromMQResponse_Positive caches the merged records (with RRSIGs).
func TestWarmFromMQResponse_Positive(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	sig := &dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeAAAA, OrigTTL: 300}
	resp := mqTestMsg()
	resp.Answer = append(resp.Answer, mqA("192.0.2.1"), mqAAAA("2001:db8::1"), sig)
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, true, 0, false)
	entry, found, expired := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("AAAA not warmed: found=%t expired=%t", found, expired)
	}
	if err := entry.Unpack(); err != nil {
		t.Fatalf("unpack warmed entry: %v", err)
	}
	if len(entry.Answer) != 2 { // AAAA + its RRSIG
		t.Fatalf("warmed answer = %d records, want 2", len(entry.Answer))
	}
}

// TestWarmFromMQResponse_Negative caches NODATA with the denial proofs.
func TestWarmFromMQResponse_Negative(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	resp := mqTestMsg()
	resp.Authoritative = true
	resp.Ns = append(resp.Ns, &dns.SOA{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Ns: "ns1.example.com.", Mbox: "hostmaster.example.com.", Serial: 1, Minttl: 300})
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, true, 0, false)
	entry, found, expired := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("NODATA not warmed: found=%t expired=%t", found, expired)
	}
	if err := entry.Unpack(); err != nil {
		t.Fatalf("unpack warmed entry: %v", err)
	}
	if len(entry.Answer) != 0 || len(entry.Authority) != 1 {
		t.Fatalf("warmed negative = answer %d / authority %d, want 0/1", len(entry.Answer), len(entry.Authority))
	}
}

// TestWarmFromMQResponse_Referral warms nothing — a referral carries NS in
// authority, no SOA, no records.
func TestWarmFromMQResponse_Referral(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	resp := mqTestMsg()
	resp.Ns = append(resp.Ns, &dns.NS{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, Ns: "ns1.example.com."})
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, true, 0, false)
	if _, found, _ := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil); found {
		t.Fatal("referral warmed the cache")
	}
}

// TestWarmFromMQResponse_Truncated warms nothing.
func TestWarmFromMQResponse_Truncated(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	resp := mqTestMsg()
	resp.Truncated = true
	resp.Answer = append(resp.Answer, mqAAAA("2001:db8::1"))
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}
	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, true, 0, false)
	if _, found, _ := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil); found {
		t.Fatal("truncated response warmed the cache")
	}
}

// TestMQResponseInvalid pins the RFC 10029 §3.5 invalid shapes that the
// optionless-retry wiring consumes via mqResponseInvalid.
func TestMQResponseInvalid(t *testing.T) {
	if mqResponseInvalid(nil) {
		t.Error("nil response is never invalid")
	}
	plain := new(dns.Msg)
	if mqResponseInvalid(plain) {
		t.Error("option-free response is never invalid")
	}
	valid := new(dns.Msg)
	valid.Pseudo = append(valid.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}})
	if mqResponseInvalid(valid) {
		t.Error("single MQRESPONSE with distinct types is valid")
	}
	dup := new(dns.Msg)
	dup.Pseudo = append(dup.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}, &dns.MQRESPONSE{Types: []uint16{dns.TypeMX}})
	if !mqResponseInvalid(dup) {
		t.Error("duplicated MQTYPE-Response option must be invalid (§3.5)")
	}
	dupQTx := new(dns.Msg)
	dnsutil.SetQuestion(dupQTx, "example.com.", dns.TypeA)
	dupQTx.Pseudo = append(dupQTx.Pseudo, &dns.MQRESPONSE{Types: []uint16{dns.TypeA}})
	if !mqResponseInvalid(dupQTx) {
		t.Error("QTx duplicating the primary QTYPE must be invalid (§3.5)")
	}
}

// TestWarmFromMQResponse_BogusNotCached pins the bogus gate at the single
// funnel: a level that failed DNSSEC validation (EDE DNSBogus / RRSIGs
// missing) must not warm QTx records — the forwarding path gated its MQ
// warm on edeCode == 0, and the recursive call site inherited only the
// comment.  An EDE-free level still warms (the control half).
func TestWarmFromMQResponse_BogusNotCached(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	sig := &dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeAAAA, OrigTTL: 300}
	resp := mqTestMsg()
	resp.Answer = append(resp.Answer, mqAAAA("2001:db8::1"), sig)
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}

	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, false, dns.ExtendedErrorDNSBogus, false)
	if _, found, _ := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil); found {
		t.Fatal("a DNSSEC-bogus level warmed QTx records into the cache")
	}

	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, false, dns.ExtendedErrorRRSIGsMissing, false)
	if _, found, _ := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil); found {
		t.Fatal("an RRSIGs-missing level warmed QTx records into the cache")
	}

	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, false, 0, false)
	entry, found, _ := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil)
	if !found {
		t.Fatal("an EDE-free level must still warm QTx records")
	}
	if err := entry.Unpack(); err != nil {
		t.Fatalf("unpack warmed entry: %v", err)
	}
}

// TestWarmFromMQResponse_PreservesADSuppression pins the funnel's meta
// pass-through: a validated opt-out level (RFC 5155 §9.2) warms QTx entries
// with the ADSuppressed mark — an unmarked entry would assert AD on every
// later cache hit.
func TestWarmFromMQResponse_PreservesADSuppression(t *testing.T) {
	r := &Resolver{cache: cache.New(config.LimitSettings{}, config.LimitSettings{}, nil, nil)}
	sig := &dns.RRSIG{Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300}, TypeCovered: dns.TypeAAAA, OrigTTL: 300}
	resp := mqTestMsg()
	resp.Answer = append(resp.Answer, mqA("192.0.2.1"), mqAAAA("2001:db8::1"), sig)
	mqr := &dns.MQRESPONSE{Types: []uint16{dns.TypeAAAA}}

	r.warmFromMQResponse(resp, "example.com.", dns.ClassINET, mqr, nil, nil, true, 0, true)

	entry, found, expired := r.cache.Get("example.com.", dns.TypeAAAA, dns.ClassINET, nil)
	if !found || expired {
		t.Fatalf("AAAA not warmed: found=%t expired=%t", found, expired)
	}
	if !entry.ADSuppressed {
		t.Error("warm funnel dropped the ADSuppressed mark — the warmed entry would assert AD on every hit")
	}
}
